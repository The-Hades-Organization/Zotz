//! Free text of the specification (ids, names, state ids, JSON paths, notes) on its way into a generated file. That text
//! comes from a file or from a capture, so every output passes it through one of these functions instead of writing it
//! as it is. Text inside a string literal goes through the escape of the target language (`{:?}` in Rust, `lua_str`,
//! `json_string`), not through here.

pub(crate) use zotz_spec::text::{is_unprintable, one_line};

/// The text as inline Markdown code, for reports and doc comments: nothing in it can close the backticks.
pub(crate) fn code_span(text: &str) -> String {
    if text.is_empty() {
        // Two backticks in a row would open a longer span, up to the next pair.
        return "`(empty)`".to_owned();
    }
    format!("`{}`", one_line(text).replace('`', "'"))
}

/// The text in a Markdown sentence, outside backticks: no HTML, code span, image or link with a text of its own can start in it.
/// Some viewers still turn a bare address into a link to that same address.
pub(crate) fn prose(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in one_line(text).chars() {
        match character {
            '`' => out.push('\''),
            '<' => out.push_str("&lt;"),
            '\\' | '[' | ']' => {
                out.push('\\');
                out.push(character);
            }
            other => out.push(other),
        }
    }
    out.replace("://", ":\\//").replace("www.", "www\\.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_names_do_not_change() {
        for name in [
            "to_device.op_0x01",
            "Get Item",
            "$.rows.id",
            "leitura/ação",
            "読む",
            "می\u{200c}خواهم",
        ] {
            assert_eq!(one_line(name), name);
            assert_eq!(prose(name), name);
            assert_eq!(code_span(name), format!("`{name}`"));
        }
    }

    #[test]
    fn a_sentence_has_no_link_image_or_markup_from_the_text() {
        assert_eq!(prose("![a](https://b.example)"), "!\\[a\\](https:\\//b.example)");
        assert_eq!(prose("www.b.example <img> `x`"), "www\\.b.example &lt;img> 'x'");
        assert_eq!(prose("\\[a]"), "\\\\\\[a\\]");
    }

    #[test]
    fn a_code_span_cannot_be_closed_from_inside() {
        assert_eq!(code_span("a`b"), "`a'b`");
        assert_eq!(code_span("\n```\n"), "`[U+000A]'''[U+000A]`");
        assert_eq!(code_span(""), "`(empty)`");
    }
}
