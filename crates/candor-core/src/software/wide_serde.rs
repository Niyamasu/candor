//! Lossless, readable serde for registry text: valid UTF-16 serializes as a JSON string, any
//! other text (an unpaired surrogate) as `{"units": [...]}`. Both forms read back to the same
//! units, so a report never depends on a lossy conversion.

use candor_os::WideText;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The two serialized forms.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum WireForm {
    /// Valid Unicode.
    Text(String),
    /// Raw UTF-16 units.
    Units {
        /// The units.
        units: Vec<u16>,
    },
} // End of enum WireForm.

/// The wire form of `text`.
fn wire_of(text: &WideText) -> WireForm {
    match text.to_string_exact() {
        Some(exact) => WireForm::Text(exact),
        None => WireForm::Units {
            units: text.units().to_vec(),
        },
    } // End of match to_string_exact.
} // End of fn wire_of.

/// The text of a wire form.
fn text_of(wire: WireForm) -> WideText {
    match wire {
        WireForm::Text(text) => WideText::from_str_units(&text),
        WireForm::Units { units } => WideText::from_units(units),
    } // End of match wire.
} // End of fn text_of.

/// Serializes `text` losslessly.
///
/// # Errors
///
/// Whatever the serializer returns.
pub(crate) fn serialize<S: Serializer>(text: &WideText, serializer: S) -> Result<S::Ok, S::Error> {
    wire_of(text).serialize(serializer)
} // End of fn serialize.

/// Reads either form.
///
/// # Errors
///
/// Whatever the deserializer returns for input of neither form.
pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<WideText, D::Error> {
    WireForm::deserialize(deserializer).map(text_of)
} // End of fn deserialize.

/// The same for `Option<WideText>`.
pub(crate) mod option {
    use candor_os::WideText;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::{WireForm, text_of, wire_of};

    /// Serializes `text` losslessly, `null` for `None`.
    ///
    /// # Errors
    ///
    /// Whatever the serializer returns.
    pub(crate) fn serialize<S: Serializer>(
        text: &Option<WideText>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        text.as_ref().map(wire_of).serialize(serializer)
    } // End of fn serialize.

    /// Reads either form or `null`.
    ///
    /// # Errors
    ///
    /// Whatever the deserializer returns for input of neither form.
    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<WideText>, D::Error> {
        Option::<WireForm>::deserialize(deserializer).map(|wire| wire.map(text_of))
    } // End of fn deserialize.
} // End of mod option.

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct Holder {
        #[serde(with = "super")]
        text: WideText,
        #[serde(with = "super::option")]
        maybe: Option<WideText>,
    } // End of struct Holder.

    #[test]
    fn valid_text_is_a_string_and_surrogates_round_trip() -> Result<(), serde_json::Error> {
        let holder = Holder {
            text: WideText::from_str_units("App"),
            maybe: Some(WideText::from_units(vec![0xD800, 0x41])),
        };
        let json: String = serde_json::to_string(&holder)?;
        let back: Holder = serde_json::from_str(&json)?;

        assert_eq!(json, r#"{"text":"App","maybe":{"units":[55296,65]}}"#);
        assert_eq!(back, holder);
        Ok(())
    } // End of fn valid_text_is_a_string_and_surrogates_round_trip.
} // End of mod tests.
