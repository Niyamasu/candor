//! The native whole-file route: cookie stores quarantined through the Phase 2 pipeline.
//!
//! 1. [`native_rules`] narrows the embedded rules (`rules/privacy.toml`) to the chosen profiles:
//!    the rule root becomes `<root>\<profile>` and each `*/...` include loses its `*/`, so the
//!    walk sees only those profiles; the builder still refuses roots reached through a link.
//! 2. [`build_native_plan`] refuses while a chosen browser runs, builds the plan with the
//!    normal builder (exclusions, protected paths, files in use, cloud and link checks), and
//!    refuses the whole plan when any line is not a whole cookie store of a chosen profile,
//!    or is not Review, quarantined and unselected.
//! 3. [`recheck_before_execution`] runs the browser check again right before the executor;
//!    the executor's own files-in-use re-check is the second layer.

use std::collections::BTreeSet;

use candor_os::{Browser, CancelToken, Limitation, LimitationSeverity, Message, ResourceProbe};
use candor_rules::{RiskLevel, Rule, RuleSet, RuleSetSource, SUPPORTED_SCHEMA, load_rule_set};

use super::running::ensure_browsers_closed;
use super::stores::is_profile_cookie_store;
use super::{
    BrowserProfile, PrivacyError, PrivacyItem, PrivacyItemKind, PrivacyRoute, browser_id,
    is_profile_name,
};
use crate::cleaning::{CleanupPlan, ItemKind, PlanAction, PlanInputs, PlanItem, build_plan};

/// The privacy rule file, embedded at build time.
pub const PRIVACY_RULES: &str = include_str!("../../../../rules/privacy.toml");

/// The include prefix that stands for "any profile folder" in the rule file.
const ANY_PROFILE_PREFIX: &str = "*/";

/// The rule id of `browser`'s cookie rule.
#[must_use]
pub fn cookie_rule_id(browser: Browser) -> &'static str {
    match browser {
        Browser::Chrome => "privacy.chrome.cookies",
        Browser::Edge => "privacy.edge.cookies",
        Browser::Firefox => "privacy.firefox.cookies",
    } // End of match browser.
} // End of fn cookie_rule_id.

/// The browser whose cookie rule has `rule_id`, if any.
#[must_use]
pub fn browser_of_rule(rule_id: &str) -> Option<Browser> {
    [Browser::Chrome, Browser::Edge, Browser::Firefox]
        .into_iter()
        .find(|browser| cookie_rule_id(*browser) == rule_id)
} // End of fn browser_of_rule.

/// Loads the embedded privacy rules.
///
/// # Errors
///
/// [`PrivacyError::Rules`] when the embedded file does not load (a build defect).
pub fn privacy_rule_set() -> Result<RuleSet, PrivacyError> {
    load_rule_set(PRIVACY_RULES).map_err(PrivacyError::Rules)
} // End of fn privacy_rule_set.

/// The privacy rules narrowed to the profiles of the `chosen` cookie items.
///
/// # Errors
///
/// [`PrivacyError::NoItemsChosen`] for an empty choice; [`PrivacyError::RouteNotOffered`] for an
/// item without the native route; [`PrivacyError::UnsafeProfileName`] for a profile name that is
/// not one plain folder name; [`PrivacyError::RuleMissing`] when `rules` lacks a usable rule.
pub fn native_rules(chosen: &[PrivacyItem], rules: &RuleSet) -> Result<RuleSet, PrivacyError> {
    let profiles: Vec<&BrowserProfile> = native_profiles(chosen)?;
    let browsers: BTreeSet<Browser> = profiles.iter().map(|profile| profile.browser).collect();
    let mut narrowed: Vec<Rule> = Vec::with_capacity(browsers.len());

    for browser in browsers {
        let rule: Rule = narrowed_rule(rules, browser, &profiles)?;

        narrowed.push(rule);
    } // End of for browser.

    let source = RuleSetSource {
        schema: SUPPORTED_SCHEMA,
        ruleset: rules.id().clone(),
        rules: narrowed,
    };

    Ok(RuleSet::new(source, rules.hash()))
} // End of fn native_rules.

/// Builds the native plan of the `chosen` cookie items; `inputs.rules` must come from
/// [`native_rules`] for the same choice.
///
/// # Errors
///
/// [`PrivacyError::BrowserRunning`] (or [`PrivacyError::Os`] when the processes cannot be
/// listed) while a chosen browser runs; the errors of [`native_rules`] for a bad choice;
/// [`PrivacyError::Plan`] when building fails; [`PrivacyError::PlanLineRefused`] when a line is
/// not a whole cookie store of a chosen profile.
///
/// The plan carries [`native_plan_notes`] first in its limitations (see [`note_limitations`]),
/// so every report format, the saved plan and its later dry run state the losses.
pub fn build_native_plan(
    inputs: &PlanInputs<'_>,
    chosen: &[PrivacyItem],
) -> Result<CleanupPlan, PrivacyError> {
    let profiles: Vec<&BrowserProfile> = native_profiles(chosen)?;
    let browsers: BTreeSet<Browser> = profiles.iter().map(|profile| profile.browser).collect();

    ensure_browsers_closed(&browsers, inputs.processes, inputs.cancel)?;

    let mut plan: CleanupPlan = build_plan(inputs)?;

    verify_lines(&plan, &profiles)?;

    let notes: Vec<Limitation> = note_limitations(chosen);

    plan.limitations.splice(0..0, notes);
    Ok(plan)
} // End of fn build_native_plan.

/// The `why` message id of the limitations that carry [`native_plan_notes`].
pub const NOTE_WHY_ID: &str = "privacy-plan-note-why";

/// [`native_plan_notes`] as informational plan limitations (what = the note, why =
/// [`NOTE_WHY_ID`]), in the same order.
#[must_use]
pub fn note_limitations(chosen: &[PrivacyItem]) -> Vec<Limitation> {
    native_plan_notes(chosen)
        .into_iter()
        .map(|note| Limitation::new(note, Message::new(NOTE_WHY_ID), LimitationSeverity::Info))
        .collect()
} // End of fn note_limitations.

/// True for a limitation made by [`note_limitations`].
#[must_use]
pub fn is_note_limitation(limitation: &Limitation) -> bool {
    limitation.why().id() == NOTE_WHY_ID
} // End of fn is_note_limitation.

/// The browsers whose cookie rules produced lines of `plan`.
#[must_use]
pub fn plan_browsers(plan: &CleanupPlan) -> BTreeSet<Browser> {
    plan.items
        .iter()
        .filter_map(|item| browser_of_rule(&item.rule.rule_id))
        .collect()
} // End of fn plan_browsers.

/// Checks, right before execution, that no browser behind a line of `plan` runs; a plan with
/// no privacy line passes untouched, so every executor path may call it.
///
/// # Errors
///
/// [`PrivacyError::BrowserRunning`], or [`PrivacyError::Os`] when the processes cannot be
/// listed.
pub fn recheck_before_execution(
    plan: &CleanupPlan,
    processes: &dyn ResourceProbe,
    cancel: &CancelToken,
) -> Result<(), PrivacyError> {
    let browsers: BTreeSet<Browser> = plan_browsers(plan);

    ensure_browsers_closed(&browsers, processes, cancel)
} // End of fn recheck_before_execution.

/// The notes shown with a native plan: every chosen item's loss first, then the browser that
/// must stay closed and the quarantine limit (same-disk quarantine frees nothing until purge).
#[must_use]
pub fn native_plan_notes(chosen: &[PrivacyItem]) -> Vec<Message> {
    let mut notes: Vec<Message> = chosen.iter().map(|item| item.loss.clone()).collect();
    let browsers: BTreeSet<Browser> = chosen.iter().filter_map(PrivacyItem::browser).collect();

    for browser in browsers {
        notes.push(
            Message::new("privacy-plan-note-closed").with_arg("browser", browser_id(browser)),
        );
    } // End of for browser.

    notes.push(Message::new("privacy-plan-note-quarantine"));
    notes
} // End of fn native_plan_notes.

/// The profiles of the chosen items, after checking each offers the native route.
fn native_profiles(chosen: &[PrivacyItem]) -> Result<Vec<&BrowserProfile>, PrivacyError> {
    let is_empty = chosen.is_empty();

    if is_empty {
        return Err(PrivacyError::NoItemsChosen);
    } // End of if is_empty.

    chosen.iter().map(native_profile).collect()
} // End of fn native_profiles.

/// The profile of one chosen item that offers the native route.
fn native_profile(item: &PrivacyItem) -> Result<&BrowserProfile, PrivacyError> {
    let is_cookies = item.kind == PrivacyItemKind::Cookies;
    let is_offered = is_cookies && item.offers(PrivacyRoute::NativeWholeFile);
    let not_offered = || PrivacyError::RouteNotOffered {
        id: item.id.clone(),
    };
    let profile: &BrowserProfile = item
        .profile
        .as_ref()
        .filter(|_| is_offered)
        .ok_or_else(not_offered)?;
    let is_safe_name = is_profile_name(profile.browser, &profile.name);

    if !is_safe_name {
        return Err(PrivacyError::UnsafeProfileName {
            name: profile.name.clone(),
        });
    } // End of if not is_safe_name.

    Ok(profile)
} // End of fn native_profile.

/// `browser`'s cookie rule with one root per chosen profile and the `*/` cut from each include.
fn narrowed_rule(
    rules: &RuleSet,
    browser: Browser,
    profiles: &[&BrowserProfile],
) -> Result<Rule, PrivacyError> {
    let rule_id: &'static str = cookie_rule_id(browser);
    let missing = || PrivacyError::RuleMissing {
        rule_id: rule_id.to_owned(),
    };
    let base: &Rule = rules.rule(rule_id).ok_or_else(missing)?;
    let [root] = base.detect.roots.as_slice() else {
        return Err(missing());
    }; // End of let-else root.
    let includes: Option<Vec<String>> = base
        .detect
        .include
        .iter()
        .map(|pattern| pattern.strip_prefix(ANY_PROFILE_PREFIX).map(str::to_owned))
        .collect();
    let Some(include) = includes else {
        return Err(missing());
    }; // End of let-else include.
    let roots: Vec<String> = profiles
        .iter()
        .filter(|profile| profile.browser == browser)
        .map(|profile| format!("{root}\\{}", profile.name))
        .collect();
    let mut narrowed: Rule = base.clone();

    narrowed.detect.roots = roots;
    narrowed.detect.include = include;
    Ok(narrowed)
} // End of fn narrowed_rule.

/// Refuses the plan when any line is not an acceptable native line.
fn verify_lines(plan: &CleanupPlan, profiles: &[&BrowserProfile]) -> Result<(), PrivacyError> {
    let refused: Option<&PlanItem> = plan
        .items
        .iter()
        .find(|item| !is_acceptable_line(item, profiles));

    match refused {
        Some(item) => Err(PrivacyError::PlanLineRefused {
            path: item.path.clone(),
        }),
        None => Ok(()),
    } // End of match refused.
} // End of fn verify_lines.

/// True for a file line of a cookie rule that is a cookie store of a chosen profile of that
/// browser, Review, quarantined and not pre-selected.
fn is_acceptable_line(item: &PlanItem, profiles: &[&BrowserProfile]) -> bool {
    let rule_browser: Option<Browser> = browser_of_rule(&item.rule.rule_id);
    let is_store = profiles.iter().any(|profile| {
        rule_browser == Some(profile.browser) && is_profile_cookie_store(profile, &item.path)
    });
    let is_file = item.kind == ItemKind::File;
    let is_quarantined = item.action == PlanAction::Quarantine;
    let is_review = item.risk == RiskLevel::Review;

    is_store && is_file && is_quarantined && is_review && !item.preselected
} // End of fn is_acceptable_line.

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn cookies_item(browser: Browser, name: &str) -> PrivacyItem {
        let profile = BrowserProfile {
            browser,
            dir: PathBuf::from(format!("X:\\p\\{name}")),
            name: name.to_owned(),
        };

        super::super::privacy_items(&[profile])
            .into_iter()
            .find(|item| item.kind == PrivacyItemKind::Cookies)
            .unwrap()
    }

    #[test]
    fn embedded_rules_load_and_every_include_names_one_profile() {
        let rules = privacy_rule_set().unwrap();

        for browser in [Browser::Chrome, Browser::Edge, Browser::Firefox] {
            let rule = rules.rule(cookie_rule_id(browser)).unwrap();

            assert_eq!(rule.risk, RiskLevel::Review);
            assert_eq!(rule.detect.roots.len(), 1);
            assert!(rule.detect.include.iter().all(|p| p.starts_with("*/")));
            assert_eq!(browser_of_rule(&rule.id), Some(browser));
        }
    }

    #[test]
    fn narrowing_keeps_only_the_chosen_profiles() {
        let rules = privacy_rule_set().unwrap();
        let chosen = vec![cookies_item(Browser::Chrome, "Profile 2")];
        let narrowed = native_rules(&chosen, &rules).unwrap();
        let rule = narrowed.rule("privacy.chrome.cookies").unwrap();

        assert_eq!(narrowed.rules().len(), 1);
        assert!(rule.detect.roots[0].ends_with("\\User Data\\Profile 2"));
        assert_eq!(
            rule.detect.include,
            vec!["Network/Cookies", "Network/Cookies-journal"]
        );
        assert_eq!(narrowed.hash(), rules.hash());
    }

    #[test]
    fn only_cookie_items_with_safe_names_are_accepted() {
        let rules = privacy_rule_set().unwrap();
        let history: PrivacyItem = {
            let mut item = cookies_item(Browser::Edge, "Default");
            item.kind = PrivacyItemKind::History;
            item
        };
        let mut odd = cookies_item(Browser::Firefox, "a.default");
        if let Some(profile) = odd.profile.as_mut() {
            profile.name = "..\\..".to_owned();
        }

        assert!(matches!(
            native_rules(&[], &rules),
            Err(PrivacyError::NoItemsChosen)
        ));
        assert!(matches!(
            native_rules(&[history], &rules),
            Err(PrivacyError::RouteNotOffered { .. })
        ));
        assert!(matches!(
            native_rules(&[odd], &rules),
            Err(PrivacyError::UnsafeProfileName { .. })
        ));
    }

    #[test]
    fn plan_notes_state_the_loss_first() {
        let notes = native_plan_notes(&[cookies_item(Browser::Chrome, "Default")]);

        assert_eq!(notes[0].id(), "privacy-loss-cookies");
        assert_eq!(
            notes.last().map(Message::id),
            Some("privacy-plan-note-quarantine")
        );
    }
}
