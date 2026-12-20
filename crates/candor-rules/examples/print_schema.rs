//! Prints the rule-file JSON Schema; `rules/schema/rules.schema.json` is this output:
//! `cargo run -p candor-rules --example print_schema > rules/schema/rules.schema.json`.

#![forbid(unsafe_code)]

use std::io::Write;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let schema: serde_json::Value = candor_rules::schema::rule_file_schema();
    let text: String = serde_json::to_string_pretty(&schema)?;
    let mut stdout = std::io::stdout().lock();

    writeln!(stdout, "{text}")?;
    stdout.flush()?;

    Ok(())
} // End of fn main.
