# candor-rules

Cleanup rule schema, loader and validation; the rule data itself lives in the repository's `rules/` folder, not in this crate.
Source: `candor-rules/Cargo.toml:3`.

The crate is pure: it reads no files and makes no OS calls (`candor-rules/src/lib.rs:15`), and it forbids `unsafe` code (`candor-rules/src/lib.rs:17`).

## What a rule is

A rule file is TOML holding one `RuleSet`. Each `Rule` names where it looks (`Detect`), what must hold before acting (`Preconditions`), its `RiskLevel` (Safe, Review or Advanced), the `RuleAction` it proposes and how the benefit is measured (`Measure`). `title`, `description` and `benefit` are Fluent message ids defined in `i18n/en-US/rules.ftl`, never display text. Unknown fields are rejected. Source: `candor-rules/src/lib.rs:1`, `candor-rules/src/model.rs:104`.

The rule data and its history are in `../../rules/` (`privacy.toml`, `windows-core.toml`, `schema/rules.schema.json`, `tests/`); the rule changelog is [`../../rules/CHANGELOG.md`](../../rules/CHANGELOG.md). Source: directory listing of `rules/`.

## Public API

| Item | Role | Source |
|---|---|---|
| `load_rule_set(text: &str) -> Result<RuleSet, RuleSetError>` | Parses TOML, checks the schema major, validates against the generated JSON Schema, lints, and hashes the source bytes | `src/lib.rs:36` |
| `RuleSet`, `RuleSetSource`, `RuleSetId`, `RuleSetHash` | The loaded set (`id()`, `rules()`, `hash()`, `rule(id)`), its serde form, its id, and the SHA-256 of the source (`RuleSetHash::of_bytes`) | `src/model.rs:14-100` |
| `SUPPORTED_SCHEMA` (`u32`) | The schema major this crate accepts, currently `1` | `src/model.rs:14` |
| `Rule`, `RiskLevel`, `Detect`, `DetectKind`, `RuleRoot`, `KnownRoot`, `Preconditions`, `RuleAction`, `RuleProgram`, `Measure`, `MeasureExpected`, `MeasureVerify`, `Reference` | The rule model (re-exported at the crate root) | `src/model.rs:105-338` |
| `schema::rule_file_schema()`, `schema::schema_problems(&Value)` | The JSON Schema generated from the types, and schema violations as problems | `src/schema.rs:20,31` |
| `validate::lint(&RuleSetSource)`, `validate::check_schema_version(u32)`, `validate::parse_root(&str)` | The lint (references required, Advanced only through `os-command`, roots only under known roots, no root in protected areas, globs that compile) | `src/validate.rs:75,60,420`; `src/lib.rs:7-12` |
| `RuleSetError`, `RuleProblem`, `ProblemKind` | Typed errors that list every problem at once (`Parse`, `UnsupportedSchema`, `Invalid`) | `src/error.rs:6,42,54` |

## Place in the workspace

- Intra-workspace dependencies: none; it depends on external crates only (`globset`, `jsonschema`, `schemars`, `serde`, `serde_json`, `sha2`, `thiserror`, `toml`). Source: `Cargo.toml:10-18`.
- Used by: `candor-cli`, `candor-core`, `candor-gui`. Source: grep of `crates/*/Cargo.toml`.

See also [`../../README.md`](../../README.md) and [`../../docs/PLAN.md`](../../docs/PLAN.md).
