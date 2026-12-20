//! Self-contained HTML reports beside the JSON and Markdown ones (PLAN.md Phase 5 "Reports").
//!
//! Every report is one file: inline CSS, no script, no image, no font, no link and no URL to
//! anything outside the file (rule 9), so it opens offline and leaks nothing; a
//! Content-Security-Policy `<meta>` forbids every fetch as a second line of defence. Every
//! sentence comes from the [`MessageFormatter`]; the HTML is built from the report's own
//! Markdown (headings, paragraphs, `- ` bullets, pipe tables and inline code, the subset
//! Candor's reports write), and every piece of text is HTML-escaped before it is written.

use candor_os::Message;

use crate::cleaning::{CleanupPlan, ConfirmedPlan};
use crate::execute::ExecutionSummary;

use super::{MessageFormatter, ReportError, execution_report, plan_report};

/// The message id of the title used when a report has no heading.
pub const HTML_TITLE_ID: &str = "records-report-html-title";

/// The inline style sheet of every report (follows the system light or dark theme).
const STYLE: &str = "body{font-family:system-ui,sans-serif;margin:2rem;line-height:1.4;}\
table{border-collapse:collapse;margin:0.5rem 0 1rem;}\
th,td{border:1px solid #999;padding:0.25rem 0.5rem;text-align:left;vertical-align:top;}\
th{background:#eee;}\
code{font-family:ui-monospace,Consolas,monospace;overflow-wrap:anywhere;}\
@media (prefers-color-scheme: dark){body{background:#1e1e1e;color:#e6e6e6;}\
th{background:#333;}th,td{border-color:#666;}}";

/// The policy that forbids every fetch, script, frame, form and base URL.
const CONTENT_SECURITY_POLICY: &str =
    "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'";

/// The deepest Markdown heading level.
const MAX_HEADING_LEVEL: usize = 6;

/// What one Markdown line is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Line<'a> {
    /// An empty line: ends a list or table.
    Blank,
    /// `#` to `######` and the heading text.
    Heading {
        /// 1 to 6.
        level: usize,
        /// The text after the marks.
        text: &'a str,
    },
    /// `- text`.
    Bullet(&'a str),
    /// `| a | b |`.
    TableRow(&'a str),
    /// Any other line.
    Paragraph(&'a str),
} // End of enum Line.

/// The block left open between lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Open {
    /// No list or table.
    Nothing,
    /// A `<ul>`.
    List,
    /// A `<table>` with an open `<tbody>`.
    Table,
} // End of enum Open.

/// Writes HTML blocks line by line.
struct Renderer {
    /// The HTML written so far.
    out: String,
    /// The block still open.
    open: Open,
} // End of struct Renderer.

impl Renderer {
    /// An empty renderer with room for about `capacity` bytes.
    fn with_capacity(capacity: usize) -> Self {
        Self {
            out: String::with_capacity(capacity),
            open: Open::Nothing,
        }
    } // End of fn with_capacity.

    /// Closes the open list or table.
    fn close(&mut self) {
        match self.open {
            Open::Nothing => {}
            Open::List => self.out.push_str("</ul>\n"),
            Open::Table => self.out.push_str("</tbody>\n</table>\n"),
        } // End of match self.open.

        self.open = Open::Nothing;
    } // End of fn close.

    /// Writes `<hN>`.
    fn heading(&mut self, level: usize, text: &str) {
        let tag: String = format!("h{level}");

        self.close();
        push_element(&mut self.out, &tag, text);
        self.out.push('\n');
    } // End of fn heading.

    /// Writes `<p>`.
    fn paragraph(&mut self, text: &str) {
        self.close();
        push_element(&mut self.out, "p", text);
        self.out.push('\n');
    } // End of fn paragraph.

    /// Writes one `<li>`, opening the list first when needed.
    fn bullet(&mut self, text: &str) {
        let is_in_list = self.open == Open::List;

        if !is_in_list {
            self.close();
            self.out.push_str("<ul>\n");
            self.open = Open::List;
        } // End of if is_in_list.

        push_element(&mut self.out, "li", text);
        self.out.push('\n');
    } // End of fn bullet.

    /// Writes a header row (`<thead>`) and opens the body of a new table.
    fn table_header(&mut self, row: &str) {
        self.close();
        self.out.push_str("<table>\n<thead>\n");
        push_row(&mut self.out, "th", row);
        self.out.push_str("</thead>\n<tbody>\n");
        self.open = Open::Table;
    } // End of fn table_header.

    /// Writes one body row, opening a table without a header first when needed.
    fn table_row(&mut self, row: &str) {
        let is_in_table = self.open == Open::Table;

        if !is_in_table {
            self.close();
            self.out.push_str("<table>\n<tbody>\n");
            self.open = Open::Table;
        } // End of if is_in_table.

        push_row(&mut self.out, "td", row);
    } // End of fn table_row.
} // End of impl Renderer.

/// Writes `plan` (the dry run: every item, size and reason) as one HTML document.
///
/// # Errors
///
/// [`ReportError::Text`] when a message cannot be rendered, [`ReportError::Encode`] when the
/// plan cannot be hashed.
pub fn plan_to_html(
    plan: &CleanupPlan,
    formatter: &dyn MessageFormatter,
) -> Result<String, ReportError> {
    let markdown: String = plan_report::to_markdown(plan, formatter)?;
    let fallback_title: String = formatter.format(&Message::new(HTML_TITLE_ID))?;
    let language: String = formatter.language_tag();

    Ok(markdown_to_html(&markdown, &fallback_title, &language))
} // End of fn plan_to_html.

/// Writes one executed plan's results and measurements as one HTML document.
///
/// # Errors
///
/// [`ReportError::Text`] when a message cannot be rendered.
pub fn execution_to_html(
    plan: &ConfirmedPlan,
    summary: &ExecutionSummary,
    formatter: &dyn MessageFormatter,
) -> Result<String, ReportError> {
    let markdown: String = execution_report::to_markdown(plan, summary, formatter)?;
    let fallback_title: String = formatter.format(&Message::new(HTML_TITLE_ID))?;
    let language: String = formatter.language_tag();

    Ok(markdown_to_html(&markdown, &fallback_title, &language))
} // End of fn execution_to_html.

/// One self-contained HTML document from the Markdown a Candor report writes (such as the
/// CLI's scan report): headings, paragraphs, `- ` bullets, pipe tables (a `\|` inside a cell
/// is a literal `|`) and inline code; anything else is kept as escaped paragraph text. The
/// title is the first heading, else `fallback_title`; `language` (a BCP 47 tag, escaped) is
/// the document's `lang`.
#[must_use]
pub fn markdown_to_html(markdown: &str, fallback_title: &str, language: &str) -> String {
    let title: &str = first_heading(markdown).unwrap_or(fallback_title);
    let body: String = render_body(markdown);
    let mut document: String = String::with_capacity(body.len().saturating_add(1024));

    document.push_str("<!DOCTYPE html>\n<html lang=\"");
    push_escaped(&mut document, language);
    document.push_str("\">\n<head>\n<meta charset=\"utf-8\">\n");
    document.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"");
    document.push_str(CONTENT_SECURITY_POLICY);
    document.push_str("\">\n<meta name=\"color-scheme\" content=\"light dark\">\n<title>");
    push_escaped(&mut document, title);
    document.push_str("</title>\n<style>");
    document.push_str(STYLE);
    document.push_str("</style>\n</head>\n<body>\n<main>\n");
    document.push_str(&body);
    document.push_str("</main>\n</body>\n</html>\n");
    document
} // End of fn markdown_to_html.

/// `text` with `&`, `<`, `>`, `"` and `'` replaced by character references.
#[must_use]
pub fn escape_html(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());

    push_escaped(&mut escaped, text);
    escaped
} // End of fn escape_html.

/// Appends `text` with `&`, `<`, `>`, `"` and `'` replaced by character references.
fn push_escaped(out: &mut String, text: &str) {
    for character in text.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        } // End of match character.
    } // End of for character.
} // End of fn push_escaped.

/// The HTML blocks of `markdown`.
fn render_body(markdown: &str) -> String {
    let mut renderer = Renderer::with_capacity(markdown.len().saturating_mul(2));
    let mut lines = markdown.lines().peekable();

    while let Some(raw) = lines.next() {
        match classify(raw) {
            Line::Blank => renderer.close(),
            Line::Heading { level, text } => renderer.heading(level, text),
            Line::Bullet(text) => renderer.bullet(text),
            Line::Paragraph(text) => renderer.paragraph(text),
            Line::TableRow(row) => {
                let starts_table = renderer.open != Open::Table;
                let has_separator_next = lines.peek().is_some_and(|next| is_separator_row(next));

                if starts_table && has_separator_next {
                    // The separator row only marks the header; it is not written.
                    let _separator: Option<&str> = lines.next();

                    renderer.table_header(row);
                } else {
                    renderer.table_row(row);
                } // End of if starts_table.
            }
        } // End of match classify.
    } // End of while let raw.

    renderer.close();
    renderer.out
} // End of fn render_body.

/// The kind of one line.
fn classify(raw: &str) -> Line<'_> {
    let line: &str = raw.trim_end();
    let is_blank = line.is_empty();

    if is_blank {
        Line::Blank
    } else if let Some((level, text)) = heading_of(line) {
        Line::Heading { level, text }
    } else if let Some(text) = line.strip_prefix("- ") {
        Line::Bullet(text)
    } else if is_table_row(line) {
        Line::TableRow(line)
    } else {
        Line::Paragraph(line)
    } // End of if is_blank.
} // End of fn classify.

/// The level and text of a `# heading` line (1 to 6 marks and a space).
fn heading_of(line: &str) -> Option<(usize, &str)> {
    let marks: usize = line
        .len()
        .saturating_sub(line.trim_start_matches('#').len());
    let has_level = (1..=MAX_HEADING_LEVEL).contains(&marks);
    let rest: &str = line.get(marks..)?;
    let text: Option<&str> = rest.strip_prefix(' ');

    if has_level {
        text.map(|heading| (marks, heading.trim()))
    } else {
        None
    } // End of if has_level.
} // End of fn heading_of.

/// The text of the first heading of `markdown`.
fn first_heading(markdown: &str) -> Option<&str> {
    markdown
        .lines()
        .find_map(|line| heading_of(line.trim_end()))
        .map(|(_, text)| text)
} // End of fn first_heading.

/// True for `| ... |`.
fn is_table_row(line: &str) -> bool {
    let line: &str = line.trim_end();

    line.len() >= 2 && line.starts_with('|') && line.ends_with('|')
} // End of fn is_table_row.

/// True for a separator row such as `| --- | :-: |`.
fn is_separator_row(line: &str) -> bool {
    let is_row = is_table_row(line);

    is_row
        && table_cells(line.trim_end())
            .iter()
            .all(|cell| is_separator_cell(cell))
} // End of fn is_separator_row.

/// True for `---`, `:--`, `--:` or `:-:` (three dashes or more).
fn is_separator_cell(cell: &str) -> bool {
    let dashes: &str = cell.trim_start_matches(':').trim_end_matches(':');
    let is_long_enough = dashes.len() >= 3;

    is_long_enough && dashes.bytes().all(|byte| byte == b'-')
} // End of fn is_separator_cell.

/// The trimmed cells of a `| a | b |` row; `\|` is a literal `|`.
fn table_cells(row: &str) -> Vec<String> {
    let mut cells: Vec<String> = Vec::new();
    let mut cell = String::new();
    let mut characters = row.chars().peekable();

    while let Some(character) = characters.next() {
        match character {
            '\\' => {
                let escapes_pipe = characters.peek() == Some(&'|');

                if escapes_pipe {
                    let _pipe: Option<char> = characters.next();

                    cell.push('|');
                } else {
                    cell.push('\\');
                } // End of if escapes_pipe.
            }
            '|' => {
                cells.push(cell.trim().to_owned());
                cell.clear();
            }
            other => cell.push(other),
        } // End of match character.
    } // End of while let character.

    cells.push(cell.trim().to_owned());
    drop_outer_empty_cells(cells)
} // End of fn table_cells.

/// `cells` without the empty first and last parts that the outer pipes leave.
fn drop_outer_empty_cells(mut cells: Vec<String>) -> Vec<String> {
    let has_empty_last = cells.last().is_some_and(String::is_empty);

    if has_empty_last {
        cells.pop();
    } // End of if has_empty_last.

    let has_empty_first = cells.first().is_some_and(String::is_empty);

    if has_empty_first {
        cells.remove(0);
    } // End of if has_empty_first.

    cells
} // End of fn drop_outer_empty_cells.

/// Writes `<tr>` with one `cell_tag` element per cell.
fn push_row(out: &mut String, cell_tag: &str, row: &str) {
    out.push_str("<tr>");

    for cell in table_cells(row) {
        push_element(out, cell_tag, &cell);
    } // End of for cell.

    out.push_str("</tr>\n");
} // End of fn push_row.

/// Writes `<tag>text</tag>` with the inline code of `text` rendered.
fn push_element(out: &mut String, tag: &str, text: &str) {
    out.push('<');
    out.push_str(tag);
    out.push('>');
    push_inline(out, text);
    out.push_str("</");
    out.push_str(tag);
    out.push('>');
} // End of fn push_element.

/// Writes `text` escaped, with each `` `code` `` span (any fence length) as `<code>`; a fence
/// without its closing run stays literal text.
fn push_inline(out: &mut String, text: &str) {
    let mut rest: &str = text;

    while let Some(start) = rest.find('`') {
        let (before, from_fence) = rest.split_at_checked(start).unwrap_or((rest, ""));
        let fence_len: usize = from_fence
            .len()
            .saturating_sub(from_fence.trim_start_matches('`').len());
        let (fence, after_fence) = from_fence
            .split_at_checked(fence_len)
            .unwrap_or((from_fence, ""));

        push_escaped(out, before);

        let closing: Option<(&str, &str)> = closing_fence(after_fence, fence_len)
            .and_then(|end| after_fence.split_at_checked(end))
            .and_then(|(code, from_close)| Some((code, from_close.get(fence_len..)?)));

        match closing {
            Some((code, after_close)) => {
                out.push_str("<code>");
                push_escaped(out, code);
                out.push_str("</code>");
                rest = after_close;
            }
            None => {
                push_escaped(out, fence);
                rest = after_fence;
            }
        } // End of match closing.
    } // End of while let start.

    push_escaped(out, rest);
} // End of fn push_inline.

/// The byte offset of the first run of exactly `fence_len` backticks in `text`.
fn closing_fence(text: &str, fence_len: usize) -> Option<usize> {
    let mut run_start: usize = 0;
    let mut run_len: usize = 0;

    for (index, character) in text.char_indices() {
        let is_backtick = character == '`';

        if is_backtick {
            let starts_run = run_len == 0;

            if starts_run {
                run_start = index;
            } // End of if starts_run.

            run_len = run_len.saturating_add(1);
            continue;
        } // End of if is_backtick.

        let closes = run_len == fence_len;

        if closes {
            return Some(run_start);
        } // End of if closes.

        run_len = 0;
    } // End of for character.

    let closes_at_end = run_len == fence_len;

    closes_at_end.then_some(run_start)
} // End of fn closing_fence.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_every_special_character() {
        assert_eq!(
            escape_html(r#"<a href="x">&'</a>"#),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;&lt;/a&gt;"
        );
    } // End of fn escapes_every_special_character.

    #[test]
    fn renders_headings_lists_tables_and_code() {
        let markdown = "# Title\n\nIntro <b>\n\n## Items\n\n| A | B |\n| --- | --- |\n\
                        | `C:\\x\\|y` | 2 |\n\n- one\n- `two`\n";
        let body: String = render_body(markdown);

        assert_eq!(
            body,
            "<h1>Title</h1>\n<p>Intro &lt;b&gt;</p>\n<h2>Items</h2>\n<table>\n<thead>\n\
             <tr><th>A</th><th>B</th></tr>\n</thead>\n<tbody>\n\
             <tr><td><code>C:\\x|y</code></td><td>2</td></tr>\n</tbody>\n</table>\n\
             <ul>\n<li>one</li>\n<li><code>two</code></li>\n</ul>\n"
        );
    } // End of fn renders_headings_lists_tables_and_code.

    #[test]
    fn longer_fences_hold_backticks_and_unclosed_fences_stay_text() {
        let mut out = String::new();

        push_inline(&mut out, "``a`b`` and `open");

        assert_eq!(out, "<code>a`b</code> and `open");
    } // End of fn longer_fences_hold_backticks_and_unclosed_fences_stay_text.

    #[test]
    fn hashes_without_a_space_or_too_many_are_paragraphs() {
        assert_eq!(classify("#tag"), Line::Paragraph("#tag"));
        assert_eq!(classify("####### seven"), Line::Paragraph("####### seven"));
        assert_eq!(
            classify("### three"),
            Line::Heading {
                level: 3,
                text: "three"
            }
        );
    } // End of fn hashes_without_a_space_or_too_many_are_paragraphs.

    #[test]
    fn table_without_separator_has_no_header() {
        let body: String = render_body("| a |\n| b |\n");

        assert_eq!(
            body,
            "<table>\n<tbody>\n<tr><td>a</td></tr>\n<tr><td>b</td></tr>\n</tbody>\n</table>\n"
        );
    } // End of fn table_without_separator_has_no_header.

    #[test]
    fn document_title_falls_back_and_is_escaped() {
        let document: String = markdown_to_html("plain <text>\n", "Fallback & co", "en-US");

        assert!(document.contains("<title>Fallback &amp; co</title>"));
        assert!(document.contains("<p>plain &lt;text&gt;</p>"));
    } // End of fn document_title_falls_back_and_is_escaped.
} // End of mod tests.
