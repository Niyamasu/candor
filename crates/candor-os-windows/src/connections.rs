//! TCP and UDP endpoints per process from the extended TCP and UDP tables (no bytes, no
//! sockets).
//!
//! `GetExtendedTcpTable` with `TCP_TABLE_OWNER_PID_ALL` and `GetExtendedUdpTable` with
//! `UDP_TABLE_OWNER_PID`, for IPv4 and IPv6, need no administrator rights. They give the owning
//! process id, the endpoints and the TCP state; they give no byte counts (those need an
//! elevated kernel trace, a Limitation here).
//!
//! The tables are copied into a `u32` buffer and decoded word by word: every row of these four
//! tables is a whole number of 32-bit fields, so no pointer casts are needed to read them.

use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

use candor_os::{
    Connection, IpFamily, OsError, OsErrorKind, OsOperation, OsTarget, TcpState, TransportProtocol,
};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

use crate::error::from_win32;

/// `NO_ERROR`.
const NO_ERROR: u32 = 0;

/// `ERROR_INSUFFICIENT_BUFFER`: the table grew; retry with the size the call returned.
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// How often a table read is retried when connections appear between the size and data calls.
const MAX_TABLE_ATTEMPTS: usize = 4;

/// Words per `MIB_TCPROW_OWNER_PID`: state, local addr, local port, remote addr, remote port,
/// pid.
const TCP4_ROW_WORDS: usize = 6;

/// Words per `MIB_TCP6ROW_OWNER_PID`: local addr (4), scope, port, remote addr (4), scope,
/// port, state, pid.
const TCP6_ROW_WORDS: usize = 14;

/// Words per `MIB_UDPROW_OWNER_PID`: local addr, local port, pid.
const UDP4_ROW_WORDS: usize = 3;

/// Words per `MIB_UDP6ROW_OWNER_PID`: local addr (4), scope, port, pid.
const UDP6_ROW_WORDS: usize = 7;

/// Which table to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TableKind {
    protocol: TransportProtocol,
    family: IpFamily,
} // End of struct TableKind.

/// Lists every TCP and UDP endpoint, IPv4 and IPv6, with its owning process id.
///
/// # Errors
///
/// [`OsError`] with operation `ListConnections` when a table cannot be read.
pub fn list_connections() -> Result<Vec<Connection>, OsError> {
    let kinds: [TableKind; 4] = [
        TableKind {
            protocol: TransportProtocol::Tcp,
            family: IpFamily::V4,
        },
        TableKind {
            protocol: TransportProtocol::Tcp,
            family: IpFamily::V6,
        },
        TableKind {
            protocol: TransportProtocol::Udp,
            family: IpFamily::V4,
        },
        TableKind {
            protocol: TransportProtocol::Udp,
            family: IpFamily::V6,
        },
    ];
    let mut connections: Vec<Connection> = Vec::new();

    for kind in kinds {
        let words: Vec<u32> = read_table(kind)?;

        connections.extend(decode_table(kind, &words)?);
    } // End of for kind.

    Ok(connections)
} // End of fn list_connections.

/// Reads one table into a word buffer, growing the buffer while the table grows.
fn read_table(kind: TableKind) -> Result<Vec<u32>, OsError> {
    let mut size_bytes: u32 = 0;
    let mut last_status: u32 = ERROR_INSUFFICIENT_BUFFER;

    for _attempt in 0..MAX_TABLE_ATTEMPTS {
        let word_count: usize = usize::try_from(size_bytes.div_ceil(4)).unwrap_or(0);
        let mut words: Vec<u32> = vec![0; word_count.max(1)];
        let status: u32 = call_table(kind, &mut words, &mut size_bytes);
        let is_done = status == NO_ERROR;
        let should_grow = status == ERROR_INSUFFICIENT_BUFFER;

        if is_done {
            return Ok(words);
        } // End of if is_done.

        if !should_grow {
            return Err(table_error(status));
        } // End of if should_grow.

        last_status = status;
    } // End of for _attempt.

    Err(table_error(last_status))
} // End of fn read_table.

/// Calls the table function for `kind`; `size_bytes` is the buffer size in and the needed
/// size out.
fn call_table(kind: TableKind, words: &mut [u32], size_bytes: &mut u32) -> u32 {
    let buffer_bytes: u32 = u32::try_from(words.len().saturating_mul(4)).unwrap_or(u32::MAX);
    let table: *mut c_void = words.as_mut_ptr().cast::<c_void>();
    let family: u32 = match kind.family {
        IpFamily::V4 => u32::from(AF_INET.0),
        IpFamily::V6 => u32::from(AF_INET6.0),
    }; // End of match kind.family.

    *size_bytes = buffer_bytes;

    match kind.protocol {
        TransportProtocol::Tcp => {
            // SAFETY: `table` points to `size_bytes` writable, 4-byte-aligned bytes that outlive
            // the call; `size_bytes` is a valid in/out pointer; no sorting, reserved 0.
            unsafe {
                GetExtendedTcpTable(
                    Some(table),
                    size_bytes,
                    false,
                    family,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            }
        }
        TransportProtocol::Udp => {
            // SAFETY: as above, for the UDP table.
            unsafe {
                GetExtendedUdpTable(
                    Some(table),
                    size_bytes,
                    false,
                    family,
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            }
        }
    } // End of match kind.protocol.
} // End of fn call_table.

/// Maps a table function's Win32 status.
fn table_error(status: u32) -> OsError {
    from_win32(OsOperation::ListConnections, OsTarget::System, status)
} // End of fn table_error.

/// Decodes a table: the entry count, then that many fixed-size rows.
fn decode_table(kind: TableKind, words: &[u32]) -> Result<Vec<Connection>, OsError> {
    let Some((&count_word, rows)) = words.split_first() else {
        return Ok(Vec::new());
    }; // End of let-else count_word.
    let count: usize = usize::try_from(count_word).map_err(|_| invalid_table())?;
    let row_words: usize = row_words(kind);
    let available: usize = rows.len() / row_words;
    let is_truncated = count > available;

    if is_truncated {
        return Err(invalid_table());
    } // End of if is_truncated.

    let connections: Vec<Connection> = rows
        .chunks_exact(row_words)
        .take(count)
        .map(|row| decode_row(kind, row))
        .collect();

    Ok(connections)
} // End of fn decode_table.

/// The error for a table whose count does not fit its buffer.
fn invalid_table() -> OsError {
    OsError::new(
        OsOperation::ListConnections,
        OsTarget::System,
        OsErrorKind::InvalidData,
    )
} // End of fn invalid_table.

/// The row size of a table, in 32-bit words.
fn row_words(kind: TableKind) -> usize {
    match (kind.protocol, kind.family) {
        (TransportProtocol::Tcp, IpFamily::V4) => TCP4_ROW_WORDS,
        (TransportProtocol::Tcp, IpFamily::V6) => TCP6_ROW_WORDS,
        (TransportProtocol::Udp, IpFamily::V4) => UDP4_ROW_WORDS,
        (TransportProtocol::Udp, IpFamily::V6) => UDP6_ROW_WORDS,
    } // End of match kind.
} // End of fn row_words.

/// Decodes one row of exactly `row_words(kind)` words.
fn decode_row(kind: TableKind, row: &[u32]) -> Connection {
    match (kind.protocol, kind.family) {
        (TransportProtocol::Tcp, IpFamily::V4) => decode_tcp4(row),
        (TransportProtocol::Tcp, IpFamily::V6) => decode_tcp6(row),
        (TransportProtocol::Udp, IpFamily::V4) => decode_udp4(row),
        (TransportProtocol::Udp, IpFamily::V6) => decode_udp6(row),
    } // End of match kind.
} // End of fn decode_row.

/// The word at `index`, or 0 (rows are length-checked by `chunks_exact`, so 0 never shows).
fn word(row: &[u32], index: usize) -> u32 {
    row.get(index).copied().unwrap_or(0)
} // End of fn word.

/// An IPv4 address stored in network byte order in a 32-bit field.
fn ipv4(value: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(value.to_ne_bytes()))
} // End of fn ipv4.

/// An IPv6 address stored as 16 bytes in four consecutive words starting at `start`.
fn ipv6(row: &[u32], start: usize) -> Ipv6Addr {
    let bytes: Vec<u8> = (start..start + 4)
        .flat_map(|index| word(row, index).to_ne_bytes())
        .collect();
    let octets: [u8; 16] = bytes.try_into().unwrap_or([0; 16]);

    Ipv6Addr::from(octets)
} // End of fn ipv6.

/// A port stored in network byte order in the low 16 bits of a 32-bit field.
fn port(value: u32) -> u16 {
    let [high, low, _, _] = value.to_ne_bytes();

    u16::from_be_bytes([high, low])
} // End of fn port.

/// Maps `MIB_TCP_STATE` (1 = closed .. 12 = delete TCB).
fn tcp_state(value: u32) -> TcpState {
    match value {
        1 => TcpState::Closed,
        2 => TcpState::Listen,
        3 => TcpState::SynSent,
        4 => TcpState::SynReceived,
        5 => TcpState::Established,
        6 => TcpState::FinWait1,
        7 => TcpState::FinWait2,
        8 => TcpState::CloseWait,
        9 => TcpState::Closing,
        10 => TcpState::LastAck,
        11 => TcpState::TimeWait,
        12 => TcpState::DeleteTcb,
        _ => TcpState::Unknown,
    } // End of match value.
} // End of fn tcp_state.

/// Decodes `MIB_TCPROW_OWNER_PID`.
fn decode_tcp4(row: &[u32]) -> Connection {
    let local = SocketAddr::new(ipv4(word(row, 1)), port(word(row, 2)));
    let remote = SocketAddr::new(ipv4(word(row, 3)), port(word(row, 4)));

    Connection {
        pid: word(row, 5),
        protocol: TransportProtocol::Tcp,
        family: IpFamily::V4,
        local,
        remote: Some(remote),
        state: Some(tcp_state(word(row, 0))),
    }
} // End of fn decode_tcp4.

/// Decodes `MIB_TCP6ROW_OWNER_PID`.
fn decode_tcp6(row: &[u32]) -> Connection {
    let local = SocketAddrV6::new(ipv6(row, 0), port(word(row, 5)), 0, word(row, 4));
    let remote = SocketAddrV6::new(ipv6(row, 6), port(word(row, 11)), 0, word(row, 10));

    Connection {
        pid: word(row, 13),
        protocol: TransportProtocol::Tcp,
        family: IpFamily::V6,
        local: SocketAddr::V6(local),
        remote: Some(SocketAddr::V6(remote)),
        state: Some(tcp_state(word(row, 12))),
    }
} // End of fn decode_tcp6.

/// Decodes `MIB_UDPROW_OWNER_PID`.
fn decode_udp4(row: &[u32]) -> Connection {
    let local = SocketAddr::new(ipv4(word(row, 0)), port(word(row, 1)));

    Connection {
        pid: word(row, 2),
        protocol: TransportProtocol::Udp,
        family: IpFamily::V4,
        local,
        remote: None,
        state: None,
    }
} // End of fn decode_udp4.

/// Decodes `MIB_UDP6ROW_OWNER_PID`.
fn decode_udp6(row: &[u32]) -> Connection {
    let local = SocketAddrV6::new(ipv6(row, 0), port(word(row, 5)), 0, word(row, 4));

    Connection {
        pid: word(row, 6),
        protocol: TransportProtocol::Udp,
        family: IpFamily::V6,
        local: SocketAddr::V6(local),
        remote: None,
        state: None,
    }
} // End of fn decode_udp6.

#[cfg(test)]
mod tests {
    use super::*;

    /// A port as the table stores it: network order in the first two bytes of the field.
    fn stored_port(value: u16) -> u32 {
        let [high, low] = value.to_be_bytes();

        u32::from_ne_bytes([high, low, 0, 0])
    } // End of fn stored_port.

    #[test]
    fn a_tcp4_row_decodes_addresses_ports_state_and_pid() {
        let local_addr = u32::from_ne_bytes([127, 0, 0, 1]);
        let remote_addr = u32::from_ne_bytes([10, 1, 2, 3]);
        let words: Vec<u32> = vec![
            1,
            5,
            local_addr,
            stored_port(8080),
            remote_addr,
            stored_port(443),
            4242,
        ];
        let kind = TableKind {
            protocol: TransportProtocol::Tcp,
            family: IpFamily::V4,
        };
        let decoded = decode_table(kind, &words).unwrap();

        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].pid, 4242);
        assert_eq!(decoded[0].local, "127.0.0.1:8080".parse().unwrap());
        assert_eq!(decoded[0].remote, Some("10.1.2.3:443".parse().unwrap()));
        assert_eq!(decoded[0].state, Some(TcpState::Established));
    } // End of fn a_tcp4_row_decodes_addresses_ports_state_and_pid.

    #[test]
    fn a_count_larger_than_the_buffer_is_invalid_data() {
        let words: Vec<u32> = vec![2, 0, 0, 7];
        let kind = TableKind {
            protocol: TransportProtocol::Udp,
            family: IpFamily::V4,
        };
        let error = decode_table(kind, &words).unwrap_err();

        assert_eq!(error.kind(), OsErrorKind::InvalidData);
    } // End of fn a_count_larger_than_the_buffer_is_invalid_data.

    #[test]
    fn an_empty_buffer_has_no_rows() {
        let kind = TableKind {
            protocol: TransportProtocol::Tcp,
            family: IpFamily::V6,
        };

        assert!(decode_table(kind, &[]).unwrap().is_empty());
        assert!(decode_table(kind, &[0]).unwrap().is_empty());
    } // End of fn an_empty_buffer_has_no_rows.

    #[test]
    fn unknown_tcp_states_are_kept_as_unknown() {
        assert_eq!(tcp_state(2), TcpState::Listen);
        assert_eq!(tcp_state(99), TcpState::Unknown);
    } // End of fn unknown_tcp_states_are_kept_as_unknown.

    #[test]
    fn the_real_tables_read_and_every_tcp_row_has_a_state() {
        // Read-only: no socket is opened; the test only reads the OS tables.
        let connections = list_connections().unwrap();
        let tcp_without_state = connections.iter().any(|connection| {
            connection.protocol == TransportProtocol::Tcp && connection.state.is_none()
        });

        assert!(!tcp_without_state);
    } // End of fn the_real_tables_read_and_every_tcp_row_has_a_state.
} // End of mod tests.
