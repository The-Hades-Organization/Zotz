//! Free text of the specification (ids, names, state ids, JSON paths, notes) on its way into a generated file. That text
//! comes from a file or from a capture, so every output passes it through one of these functions instead of writing it
//! as it is. Text inside a string literal goes through the escape of the target language (`{:?}` in Rust, `lua_str`,
//! `json_string`), not through here.

use std::fmt::Write as _;

/// Characters that end a line in some target language, that its compiler refuses in a comment, or that change how the
/// text around them is shown: controls, line and paragraph separators, direction marks and invisible characters.
pub(crate) fn is_unprintable(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{ad}'
                | '\u{61c}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{fffe}'..='\u{ffff}'
                | '\u{e0000}'..='\u{e007f}'
        )
}

/// The text on one line: each unprintable character becomes its code point (`[U+000A]`).
pub(crate) fn one_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        if is_unprintable(character) {
            let _ = write!(out, "[U+{:04X}]", u32::from(character));
        } else {
            out.push(character);
        }
    }
    out
}

/// The text as inline Markdown code, for reports and doc comments: nothing in it can close the backticks.
pub(crate) fn code_span(text: &str) -> String {
    if text.is_empty() {
        // Two backticks in a row would open a longer span, up to the next pair.
        return "`(empty)`".to_owned();
    }
    format!("`{}`", one_line(text).replace('`', "'"))
}

/// The text in a Markdown sentence, outside backticks: neither HTML nor a code span can start in it.
pub(crate) fn prose(text: &str) -> String {
    one_line(text).replace('`', "'").replace('<', "&lt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_names_do_not_change() {
        for name in ["to_device.op_0x01", "Get Item", "$.rows[].id", "leitura/ação", "読む"] {
            assert_eq!(one_line(name), name);
            assert_eq!(prose(name), name);
            assert_eq!(code_span(name), format!("`{name}`"));
        }
    }

    #[test]
    fn whatever_ends_a_line_or_hides_text_becomes_a_code_point() {
        assert_eq!(one_line("a\nb\r\nc"), "a[U+000A]b[U+000D][U+000A]c");
        assert_eq!(one_line("a\u{85}b\u{2028}c\u{2029}d"), "a[U+0085]b[U+2028]c[U+2029]d");
        assert_eq!(one_line("a\u{202e}b\0"), "a[U+202E]b[U+0000]");
    }

    #[test]
    fn a_code_span_cannot_be_closed_from_inside() {
        assert_eq!(code_span("a`b"), "`a'b`");
        assert_eq!(code_span("\n```\n"), "`[U+000A]'''[U+000A]`");
        assert_eq!(code_span(""), "`(empty)`");
    }
}
