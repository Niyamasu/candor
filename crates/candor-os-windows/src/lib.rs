//! The Windows implementation of the `candor-os` traits.
//!
//! This is one of the two crates allowed to contain `unsafe` code (the other is
//! `candor-elevated`). Every `unsafe` block is small, holds one unsafe operation, sits inside a
//! safe function and carries a `// SAFETY:` comment saying why it is sound. Handles are owned
//! by [`handle::OwnedHandle`] (on Windows) and close in `Drop`.
//!
//! Everything here is read-only and needs no administrator rights: files are opened for
//! metadata or read access only, never for writing; cloud placeholders are never hydrated; a
//! capability that would need elevation is reported as a `Limitation`.
//!
//! All modules are compiled on Windows only, so the OS-neutral crates still build elsewhere.
//!
//! Module map: shared helpers ([`error`], [`handle`], [`wide`]); storage ([`volumes`],
//! [`walker`], [`content`], [`probe`], [`priority`]); resources ([`resources`],
//! [`processes`], [`system_totals`], [`connections`], [`gpu`], [`services`], [`pdh`]); own
//! cost and limits ([`self_cost`], [`job_limits`]); startup and background load
//! ([`startup`], `boot_events`, [`services_config`], [`tasks`], [`signature`]); installed
//! software ([`software`]); disk health and power ([`drives`], [`power`]).

#[cfg(windows)]
pub mod error;
#[cfg(windows)]
pub mod handle;
#[cfg(windows)]
pub mod wide;

#[cfg(windows)]
pub mod content;
#[cfg(windows)]
pub mod priority;
#[cfg(windows)]
pub mod probe;
#[cfg(windows)]
pub mod volumes;
#[cfg(windows)]
pub mod walker;

#[cfg(windows)]
pub mod connections;
#[cfg(windows)]
pub mod gpu;
#[cfg(windows)]
pub mod pdh;
#[cfg(windows)]
pub mod processes;
#[cfg(windows)]
pub mod resources;
#[cfg(windows)]
pub mod services;
#[cfg(windows)]
pub mod system_totals;

#[cfg(windows)]
pub mod job_limits;
#[cfg(windows)]
pub mod self_cost;

#[cfg(windows)]
pub mod com;
#[cfg(windows)]
pub mod file_ops;
#[cfg(windows)]
pub mod free_space;
#[cfg(windows)]
pub mod identity;
#[cfg(windows)]
pub mod known_folders;
#[cfg(windows)]
mod private_dir;
#[cfg(windows)]
pub mod recycle;
#[cfg(windows)]
pub mod security;
#[cfg(windows)]
pub mod streams;
#[cfg(windows)]
pub mod sync_root;

#[cfg(windows)]
pub mod command_runner;
#[cfg(windows)]
pub mod elevation;
#[cfg(windows)]
pub mod in_use;
#[cfg(windows)]
pub mod pipe;
#[cfg(windows)]
pub mod token;

#[cfg(windows)]
mod boot_events;
#[cfg(windows)]
pub mod drives;
#[cfg(windows)]
pub mod power;
#[cfg(windows)]
pub mod registry;
#[cfg(windows)]
pub mod services_config;
#[cfg(windows)]
pub mod signature;
#[cfg(windows)]
pub mod software;
#[cfg(windows)]
pub mod startup;
#[cfg(windows)]
pub mod tasks;

// Part G: privacy cleaning.
#[cfg(windows)]
pub mod privacy;

// Part H.2: file recovery.
#[cfg(windows)]
pub mod caller_access;
#[cfg(windows)]
pub mod held_folder;
#[cfg(windows)]
pub mod image_file;
#[cfg(windows)]
pub mod raw_volume;
#[cfg(windows)]
pub mod recovered_files;
#[cfg(windows)]
pub mod recycle_listing;
#[cfg(windows)]
pub mod shadow_copies;
#[cfg(windows)]
pub mod virtual_disk;
#[cfg(windows)]
pub mod volume_identity;
