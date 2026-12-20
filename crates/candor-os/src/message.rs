//! Fluent-backed message references and the [`Limitation`] value.
//!
//! No crate below the front ends formats user-facing text. A [`Message`] carries only a Fluent
//! message id and its named arguments; the CLI, the GUI and the reports render it from the
//! `.ftl` files under `i18n/<locale>/`. Ids are lowercase kebab-case and start with the prefix
//! of the `.ftl` file that defines them (`limitation-`, `storage-`, `resources-`, `cli-`,
//! `os-storage-`, `os-resources-`).

use std::borrow::Cow;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// One named argument value passed to a Fluent message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
#[non_exhaustive]
pub enum MessageArg {
    /// Plain text, such as a path or a process name.
    Text(String),
    /// A signed whole number.
    Integer(i64),
    /// An unsigned whole number, such as a byte count.
    Unsigned(u64),
    /// A decimal number, such as a percentage.
    Decimal(f64),
} // End of enum MessageArg.

impl From<String> for MessageArg {
    fn from(value: String) -> Self {
        Self::Text(value)
    } // End of fn from.
} // End of impl From<String> for MessageArg.

impl From<&str> for MessageArg {
    fn from(value: &str) -> Self {
        Self::Text(value.to_owned())
    } // End of fn from.
} // End of impl From<&str> for MessageArg.

impl From<i64> for MessageArg {
    fn from(value: i64) -> Self {
        Self::Integer(value)
    } // End of fn from.
} // End of impl From<i64> for MessageArg.

impl From<u64> for MessageArg {
    fn from(value: u64) -> Self {
        Self::Unsigned(value)
    } // End of fn from.
} // End of impl From<u64> for MessageArg.

impl From<u32> for MessageArg {
    fn from(value: u32) -> Self {
        Self::Unsigned(u64::from(value))
    } // End of fn from.
} // End of impl From<u32> for MessageArg.

impl From<f64> for MessageArg {
    fn from(value: f64) -> Self {
        Self::Decimal(value)
    } // End of fn from.
} // End of impl From<f64> for MessageArg.

/// Turns a value (usually an error) into the Fluent message that describes it to the user.
///
/// Every user-visible text goes through `.ftl` files, error text included: front ends render
/// `to_message()` and never print an error's English `Display` text.
pub trait ToMessage {
    /// The message describing `self`, with its arguments.
    fn to_message(&self) -> Message;
} // End of trait ToMessage.

/// A reference to a Fluent message: its id and its named arguments, sorted by name.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    id: Cow<'static, str>,
    args: BTreeMap<Cow<'static, str>, MessageArg>,
} // End of struct Message.

impl Message {
    /// Creates a message reference with no arguments.
    #[must_use]
    pub fn new(id: impl Into<Cow<'static, str>>) -> Self {
        let id: Cow<'static, str> = id.into();

        Self {
            id,
            args: BTreeMap::new(),
        }
    } // End of fn new.

    /// Adds (or replaces) one named argument and returns the message.
    #[must_use]
    pub fn with_arg(
        mut self,
        name: impl Into<Cow<'static, str>>,
        value: impl Into<MessageArg>,
    ) -> Self {
        let name: Cow<'static, str> = name.into();
        let value: MessageArg = value.into();

        self.args.insert(name, value);
        self
    } // End of fn with_arg.

    /// The Fluent message id.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    } // End of fn id.

    /// The named arguments, sorted by name.
    #[must_use]
    pub fn args(&self) -> &BTreeMap<Cow<'static, str>, MessageArg> {
        &self.args
    } // End of fn args.
} // End of impl Message.

/// How much a [`Limitation`] takes away from a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum LimitationSeverity {
    /// The result is complete; an optional detail is not available.
    Info,
    /// The result is partial: some items or numbers are missing or estimated.
    Partial,
    /// The operation could not run at all.
    Unavailable,
} // End of enum LimitationSeverity.

/// Something Candor cannot do here, said as a value: what, why, and how to enable it.
///
/// A Limitation is shown by the CLI, the GUI, reports and history instead of failing
/// silently, for example "cannot read the MFT; needs admin; run elevated".
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Limitation {
    what: Message,
    why: Message,
    how_to_enable: Option<Message>,
    severity: LimitationSeverity,
} // End of struct Limitation.

impl Limitation {
    /// Creates a limitation with no way to enable the missing capability.
    #[must_use]
    pub fn new(what: Message, why: Message, severity: LimitationSeverity) -> Self {
        Self {
            what,
            why,
            how_to_enable: None,
            severity,
        }
    } // End of fn new.

    /// Adds the message that tells the user how to enable the capability.
    #[must_use]
    pub fn with_how_to_enable(mut self, how_to_enable: Message) -> Self {
        self.how_to_enable = Some(how_to_enable);
        self
    } // End of fn with_how_to_enable.

    /// What cannot be done.
    #[must_use]
    pub fn what(&self) -> &Message {
        &self.what
    } // End of fn what.

    /// Why it cannot be done here.
    #[must_use]
    pub fn why(&self) -> &Message {
        &self.why
    } // End of fn why.

    /// How the user can enable it, when there is a way.
    #[must_use]
    pub fn how_to_enable(&self) -> Option<&Message> {
        self.how_to_enable.as_ref()
    } // End of fn how_to_enable.

    /// How much this limitation takes away from the result.
    #[must_use]
    pub fn severity(&self) -> LimitationSeverity {
        self.severity
    } // End of fn severity.
} // End of impl Limitation.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_keeps_arguments_sorted_by_name() {
        let message = Message::new("test-message")
            .with_arg("zeta", 1_u64)
            .with_arg("alpha", "text");

        let names: Vec<&str> = message.args().keys().map(AsRef::as_ref).collect();

        assert_eq!(names, vec!["alpha", "zeta"]);
        assert_eq!(message.id(), "test-message");
    } // End of fn message_keeps_arguments_sorted_by_name.

    #[test]
    fn limitation_round_trips_through_json() {
        let limitation = Limitation::new(
            Message::new("test-what"),
            Message::new("test-why").with_arg("code", 5_u32),
            LimitationSeverity::Partial,
        )
        .with_how_to_enable(Message::new("test-how"));

        let json: String = serde_json::to_string(&limitation).unwrap();
        let parsed: Limitation = serde_json::from_str(&json).unwrap();

        assert_eq!(parsed, limitation);
        assert_eq!(parsed.severity(), LimitationSeverity::Partial);
    } // End of fn limitation_round_trips_through_json.
} // End of mod tests.
