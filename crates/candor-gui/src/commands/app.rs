//! The application page: labels, the About information (version and release location; no
//! update check, rule 9) and the built-in rule list the Cleaning page offers.

use std::collections::BTreeMap;

use candor_os::Message;
use candor_rules::{RuleSet, load_rule_set};
use serde::Serialize;
use tauri::State;

use crate::commands::plan::{BUILT_IN_RULES, risk_id};
use crate::commands::session::core_error;
use crate::error::GuiError;
use crate::state::GuiState;
use crate::text::GuiText;

/// What the About page shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfoView {
    /// The program version (`CARGO_PKG_VERSION`).
    pub version: String,
    /// The data folder, for display.
    pub data_dir: String,
    /// True in portable mode (`portable.marker` beside the executable).
    pub portable: bool,
    /// The built-in cleaning rules, in file order, for the Cleaning page's rule list.
    pub rules: Vec<RuleChoiceView>,
} // End of struct AppInfoView.

/// One built-in cleaning rule the Cleaning page offers as a choice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleChoiceView {
    /// The rule id `plan_build` accepts.
    pub id: String,
    /// The rendered rule title.
    pub title: String,
    /// `safe`, `review` or `advanced`.
    pub risk: String,
} // End of struct RuleChoiceView.

/// Every `gui-` label without arguments, by message id.
///
/// # Errors
///
/// Never fails today; the `Result` keeps every command's shape the same.
#[tauri::command]
pub fn ui_text(state: State<'_, GuiState>) -> Result<BTreeMap<String, String>, GuiError> {
    Ok(state.text.ui_strings())
} // End of fn ui_text.

/// The About information.
///
/// # Errors
///
/// [`GuiError`] with the core's message when the built-in rules do not load.
#[tauri::command]
pub fn app_info(state: State<'_, GuiState>) -> Result<AppInfoView, GuiError> {
    app_info_of(&state)
} // End of fn app_info.

/// The About information of `state`, with the built-in rule list.
///
/// # Errors
///
/// [`GuiError`] with the core's message when the built-in rules do not load.
pub fn app_info_of(state: &GuiState) -> Result<AppInfoView, GuiError> {
    let version: String = env!("CARGO_PKG_VERSION").to_owned();
    let data_dir: String = state.data.dir().display().to_string();
    let portable: bool = state.data.is_portable();
    let rules: Vec<RuleChoiceView> = rule_choices(&state.text)?;

    Ok(AppInfoView {
        version,
        data_dir,
        portable,
        rules,
    })
} // End of fn app_info_of.

/// Every built-in rule as a choice, its title rendered.
fn rule_choices(text: &GuiText) -> Result<Vec<RuleChoiceView>, GuiError> {
    let rules: RuleSet = load_rule_set(BUILT_IN_RULES).map_err(|error| core_error(text, error))?;
    let choices: Vec<RuleChoiceView> = rules
        .rules()
        .iter()
        .map(|rule| RuleChoiceView {
            id: rule.id.clone(),
            title: text.render_or_id(&Message::new(rule.title.clone())),
            risk: risk_id(rule.risk).to_owned(),
        })
        .collect();

    Ok(choices)
} // End of fn rule_choices.
