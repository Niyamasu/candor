//! The Phase 5 privacy commands (part G, PLAN.md "G. Privacy cleaning").
//!
//! ```text
//! candor privacy list [--data-dir DIR]
//! candor privacy open --item ID
//! candor privacy plan --item ID... [--json | --markdown | --html] [--data-dir DIR]
//! ```
//!
//! Every item is off until it is named, and what it loses is printed first. `open` starts the
//! browser's own clear-data page (the default route) and changes nothing itself. `plan` is the
//! native route for cookie items only: a dry-run plan of whole cookie files, refused while the
//! browser runs, saved like `clean plan`; nothing moves until `clean run --plan ID --confirm
//! CODE`, which re-checks that the browser is still closed. History and form stores never match
//! a whole-file rule.

use std::ffi::OsString;
use std::path::PathBuf;

use candor_core::cleaning::CleanupPlan;
use candor_core::privacy::{
    BrowserProfile, PrivacyItem, build_native_plan, discover_profiles, find_item,
    is_note_limitation, item_label, native_plan_notes, native_rules, open_clear_data_page,
    privacy_items, privacy_rule_set, route_id,
};
use candor_core::report::html_report::plan_to_html;
use candor_core::report::plan_report;
use candor_os::{BrowserPageLauncher, Message};
use candor_rules::RuleSet;
use clap::error::ErrorKind;
use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};

use crate::care::clean::build_saved_plan;
use crate::care::{CareContext, CareSystem, Finish, emit};
use crate::care_args::{CareCommon, ReportFormat};
use crate::error::CliError;
use crate::i18n::Localizer;
use crate::plan_text::render_plan;
use crate::scan_text::TextOut;
use crate::text::{line, render};

/// Subcommand and argument ids (clap ids, not message ids).
const PRIVACY: &str = "privacy";
const LIST: &str = "list";
const OPEN: &str = "open";
const PLAN: &str = "plan";
const ITEM: &str = "item";
const DATA_DIR: &str = "data-dir";
const JSON: &str = "json";
const MARKDOWN: &str = "markdown";
const HTML: &str = "html";

/// What `candor privacy` does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivacyAction {
    /// `privacy list`: every item, none selected, each with its loss first.
    List,
    /// `privacy open --item ID`: the browser's own clear-data page.
    Open {
        /// The item id.
        item: String,
    },
    /// `privacy plan --item ID...`: the native whole-cookie-file plan (dry run, saved).
    Plan {
        /// The chosen item ids.
        items: Vec<String>,
        /// Text, JSON, Markdown or HTML.
        format: ReportFormat,
    },
} // End of enum PrivacyAction.

/// A parsed `candor privacy` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyArgs {
    /// Shared options (`--data-dir`).
    pub common: CareCommon,
    /// The action.
    pub action: PrivacyAction,
} // End of struct PrivacyArgs.

/// The `privacy` subcommand, with every help text from `cli.ftl`.
#[must_use]
pub fn command(localizer: &Localizer) -> Command {
    let list = leaf(localizer, LIST, "cli-privacy-list-about");
    let open = leaf(localizer, OPEN, "cli-privacy-open-about").arg(item_arg(localizer, false));
    let plan = leaf(localizer, PLAN, "cli-privacy-plan-about")
        .arg(item_arg(localizer, true))
        .args([
            switch(JSON, localizer.text("cli-arg-json")).conflicts_with_all([MARKDOWN, HTML]),
            switch(MARKDOWN, localizer.text("cli-arg-markdown")).conflicts_with(HTML),
            switch(HTML, localizer.text("cli-arg-html")),
        ]);

    Command::new(PRIVACY)
        .about(localizer.text("cli-privacy-about"))
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommands([list, open, plan])
} // End of fn command.

/// Whether `name` is the `privacy` subcommand.
#[must_use]
pub fn is_privacy_subcommand(name: &str) -> bool {
    name == PRIVACY
} // End of fn is_privacy_subcommand.

/// Turns the matches of `privacy` into [`PrivacyArgs`].
///
/// # Errors
///
/// A clap `MissingSubcommand` error when no known action was given.
pub fn privacy_args(matches: &ArgMatches) -> Result<PrivacyArgs, clap::Error> {
    let Some((name, action_matches)) = matches.subcommand() else {
        return Err(clap::Error::new(ErrorKind::MissingSubcommand));
    }; // End of let-else subcommand.
    let items: Vec<String> = action_matches
        .try_get_many::<String>(ITEM)
        .ok()
        .flatten()
        .map(|values| values.cloned().collect())
        .unwrap_or_default();
    let action: PrivacyAction = match name {
        LIST => PrivacyAction::List,
        OPEN => PrivacyAction::Open {
            item: items.into_iter().next().unwrap_or_default(),
        },
        PLAN => PrivacyAction::Plan {
            items,
            format: format_of(action_matches),
        },
        _ => return Err(clap::Error::new(ErrorKind::MissingSubcommand)),
    }; // End of match name.
    let data_dir: Option<PathBuf> = action_matches
        .get_one::<OsString>(DATA_DIR)
        .map(PathBuf::from);

    Ok(PrivacyArgs {
        common: CareCommon { data_dir },
        action,
    })
} // End of fn privacy_args.

/// Runs one `candor privacy` command. Only `open` starts anything (the browser's page); `plan`
/// writes only the saved plan in the data folder.
///
/// # Errors
///
/// Privacy errors as [`CliError::Core`] (unknown item, route not offered, browser running,
/// a line that is not a whole cookie store), plan, file and output errors.
pub fn run_privacy(
    args: &PrivacyArgs,
    system: CareSystem<'_>,
    launcher: &dyn BrowserPageLauncher,
    context: &mut CareContext<'_>,
) -> Result<Finish, CliError> {
    let profiles: Vec<BrowserProfile> =
        discover_profiles(system.volume, system.folders, context.cancel)?;
    let items: Vec<PrivacyItem> = privacy_items(&profiles);
    let text: String = match &args.action {
        PrivacyAction::List => list_text(&items, context.localizer),
        PrivacyAction::Open { item } => {
            let chosen: &PrivacyItem = find_item(&items, item)?;

            open_clear_data_page(chosen, launcher)?;
            opened_text(chosen, context.localizer)
        }
        PrivacyAction::Plan { items: ids, format } => {
            let chosen: Vec<PrivacyItem> = chosen_items(&items, ids)?;

            native_plan_text(&chosen, *format, system, context)?
        }
    }; // End of match action.

    emit(context.out, &text)?;
    Ok(Finish::Done)
} // End of fn run_privacy.

/// A runnable action with `--data-dir`.
fn leaf(localizer: &Localizer, name: &'static str, about: &'static str) -> Command {
    Command::new(name).about(localizer.text(about)).arg(
        Arg::new(DATA_DIR)
            .long(DATA_DIR)
            .value_name("DIR")
            .value_parser(value_parser!(OsString))
            .help(localizer.text("cli-arg-data-dir")),
    )
} // End of fn leaf.

/// `--item ID`, required; repeatable when `many`.
fn item_arg(localizer: &Localizer, many: bool) -> Arg {
    let action: ArgAction = if many {
        ArgAction::Append
    } else {
        ArgAction::Set
    }; // End of if many.

    Arg::new(ITEM)
        .long(ITEM)
        .value_name("ID")
        .required(true)
        .action(action)
        .help(localizer.text("cli-arg-privacy-item"))
} // End of fn item_arg.

/// A `--name` switch with no value.
fn switch(id: &'static str, help: String) -> Arg {
    Arg::new(id).long(id).action(ArgAction::SetTrue).help(help)
} // End of fn switch.

/// The output format of `privacy plan`.
fn format_of(matches: &ArgMatches) -> ReportFormat {
    let is_set = |id: &str| matches.try_get_one::<bool>(id).ok().flatten() == Some(&true);
    let wants_json: bool = is_set(JSON);
    let wants_markdown: bool = is_set(MARKDOWN);
    let wants_html: bool = is_set(HTML);

    if wants_json {
        ReportFormat::Json
    } else if wants_markdown {
        ReportFormat::Markdown
    } else if wants_html {
        ReportFormat::Html
    } else {
        ReportFormat::Text
    } // End of if wants_json.
} // End of fn format_of.

/// The items named by `ids`, in the order given.
fn chosen_items(items: &[PrivacyItem], ids: &[String]) -> Result<Vec<PrivacyItem>, CliError> {
    let mut chosen: Vec<PrivacyItem> = Vec::with_capacity(ids.len());

    for id in ids {
        let item: &PrivacyItem = find_item(items, id)?;

        chosen.push(item.clone());
    } // End of for id.

    Ok(chosen)
} // End of fn chosen_items.

/// Every item: id and label, then what it loses, the ways to clear it and its notes.
fn list_text(items: &[PrivacyItem], localizer: &Localizer) -> String {
    let mut text = TextOut::default();

    text.line(&line(localizer, "cli-privacy-intro", &[]));

    for item in items {
        push_item(&mut text, item, localizer);
    } // End of for item.

    text.into_text()
} // End of fn list_text.

/// One item of the list, its loss first.
fn push_item(text: &mut TextOut, item: &PrivacyItem, localizer: &Localizer) {
    let label: String = render(localizer, &item_label(item));
    let loss: String = render(localizer, &item.loss);
    let routes: Vec<String> = item
        .routes
        .iter()
        .map(|route| {
            line(
                localizer,
                "cli-privacy-route",
                &[("route", route_id(*route).to_owned())],
            )
        })
        .collect();

    text.heading(&line(
        localizer,
        "cli-privacy-item",
        &[("id", item.id.clone()), ("label", label)],
    ));
    text.line(&line(localizer, "cli-privacy-loss", &[("loss", loss)]));
    text.line(&line(
        localizer,
        "cli-privacy-routes",
        &[("routes", routes.join(", "))],
    ));

    for note in &item.notes {
        let note_text: String = render(localizer, note);

        text.line(&line(localizer, "cli-privacy-note", &[("note", note_text)]));
    } // End of for note.
} // End of fn push_item.

/// The line after the browser's page was opened.
fn opened_text(item: &PrivacyItem, localizer: &Localizer) -> String {
    let mut text = TextOut::default();
    let loss: String = render(localizer, &item.loss);

    text.line(&line(localizer, "cli-privacy-loss", &[("loss", loss)]));
    text.line(&line(
        localizer,
        "cli-privacy-opened",
        &[("id", item.id.clone())],
    ));
    text.into_text()
} // End of fn opened_text.

/// Builds and saves the native plan of `chosen`; the losses and limits come first, then the
/// plan in `format`.
fn native_plan_text(
    chosen: &[PrivacyItem],
    format: ReportFormat,
    system: CareSystem<'_>,
    context: &CareContext<'_>,
) -> Result<String, CliError> {
    let privacy_rules: RuleSet = privacy_rule_set()?;
    let rules: RuleSet = native_rules(chosen, &privacy_rules)?;
    let (plan, hash) = build_saved_plan(&rules, system, context, |inputs| {
        build_native_plan(inputs, chosen).map_err(CliError::from)
    })?;
    let body: String = match format {
        // The text form states the notes first (notes_then), so its plan body leaves them out.
        ReportFormat::Text => render_plan(&without_notes(&plan), &hash, context.localizer)?,
        ReportFormat::Json => plan_report::to_json(&plan)?,
        ReportFormat::Markdown => plan_report::to_markdown(&plan, context.localizer)?,
        ReportFormat::Html => plan_to_html(&plan, context.localizer)?,
    }; // End of match format.
    let is_text = format == ReportFormat::Text;

    if is_text {
        Ok(notes_then(&plan, chosen, &body, context.localizer))
    } else {
        Ok(body)
    } // End of if is_text.
} // End of fn native_plan_text.

/// A copy of `plan` without the note limitations (for the text form, which prints them first).
fn without_notes(plan: &CleanupPlan) -> CleanupPlan {
    let mut copy: CleanupPlan = plan.clone();

    copy.limitations
        .retain(|limitation| !is_note_limitation(limitation));
    copy
} // End of fn without_notes.

/// The plan's notes (every loss first, the browser to keep closed, the quarantine limit), then
/// `body`.
fn notes_then(
    plan: &CleanupPlan,
    chosen: &[PrivacyItem],
    body: &str,
    localizer: &Localizer,
) -> String {
    let notes: Vec<Message> = native_plan_notes(chosen);
    let mut text = TextOut::default();

    for note in &notes {
        text.line(&render(localizer, note));
    } // End of for note.

    let is_empty = plan.items.is_empty();

    if is_empty {
        text.line(&line(localizer, "cli-privacy-plan-empty", &[]));
    } // End of if is_empty.

    let mut joined: String = text.into_text();

    joined.push_str(body);
    joined
} // End of fn notes_then.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::{Invocation, parse};

    fn privacy(line: &[&str]) -> Result<PrivacyArgs, clap::Error> {
        let localizer = Localizer::en_us().unwrap();

        match parse(&localizer, line)? {
            Invocation::Privacy(args) => Ok(args),
            _ => panic!("not a privacy command"),
        } // End of match parse.
    } // End of fn privacy.

    #[test]
    fn parses_list_open_and_plan() {
        let list = privacy(&["candor", "privacy", "list"]).unwrap();
        let open = privacy(&[
            "candor",
            "privacy",
            "open",
            "--item",
            "chrome.Default.cookies",
        ]);
        let plan = privacy(&[
            "candor", "privacy", "plan", "--item", "a", "--item", "b", "--html",
        ]);

        assert_eq!(list.action, PrivacyAction::List);
        assert!(
            matches!(open, Ok(PrivacyArgs { action: PrivacyAction::Open { item }, .. }) if item == "chrome.Default.cookies")
        );
        assert!(
            matches!(plan, Ok(PrivacyArgs { action: PrivacyAction::Plan { items, format }, .. }) if items.len() == 2 && format == ReportFormat::Html)
        );
    } // End of fn parses_list_open_and_plan.

    #[test]
    fn plan_and_open_need_an_item() {
        assert!(privacy(&["candor", "privacy", "plan"]).is_err());
        assert!(privacy(&["candor", "privacy", "open"]).is_err());
        assert!(privacy(&["candor", "privacy", "open", "--item", "a", "--item", "b"]).is_err());
        assert!(privacy(&["candor", "privacy"]).is_err());
    } // End of fn plan_and_open_need_an_item.
} // End of mod tests.
