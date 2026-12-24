//! Server text is printed on a terminal. C0 controls other than tab and a line
//! ending, plus DEL and the C1 range, are how a BMC rewrites that terminal,
//! sets the window title, or on some terminals writes the clipboard. The
//! Unicode direction controls make a line read as something it does not say.
//!
//! The UART byte stream does not come through here. That path is a
//! passthrough, and stripping it would change what the node actually sent.

use std::borrow::Cow;

use serde_json::Value;

/// Drop C0 except tab, LF and a CR before LF, and drop DEL, C1 and the
/// Unicode direction controls.
pub(crate) fn strip_controls(text: &str) -> Cow<'_, str> {
    if !is_dirty(text) {
        return Cow::Borrowed(text);
    }
    let mut kept = String::with_capacity(text.len());
    // Removing a control can bring a CR and an LF together, so the CR is
    // judged by the next character that stays.
    let mut chars = text.chars().filter(|c| !is_stripped(*c)).peekable();
    while let Some(c) = chars.next() {
        if !is_lone_cr(c, chars.peek().copied()) {
            kept.push(c);
        }
    }
    Cow::Owned(kept)
}

/// The same rules, applied to every string in a JSON value, keys included.
pub(crate) fn json(mut value: Value) -> Value {
    strip_value(&mut value);
    value
}

fn strip_value(value: &mut Value) {
    match value {
        Value::String(text) => {
            if is_dirty(text) {
                *text = strip_controls(text).into_owned();
            }
        }
        Value::Array(items) => {
            for item in items {
                strip_value(item);
            }
        }
        Value::Object(map) => {
            for child in map.values_mut() {
                strip_value(child);
            }
            let dirty: Vec<String> = map.keys().filter(|key| is_dirty(key)).cloned().collect();
            for key in dirty {
                if let Some(child) = map.remove(&key) {
                    map.insert(strip_controls(&key).into_owned(), child);
                }
            }
        }
        _ => {}
    }
}

/// U+0000–U+001F except tab, LF and CR; U+007F; U+0080–U+009F; and the
/// Unicode direction controls, which reorder the text around them on screen.
fn is_stripped(c: char) -> bool {
    matches!(
        c,
        '\u{0000}'..='\u{0008}'
            | '\u{000b}'
            | '\u{000c}'
            | '\u{000e}'..='\u{001f}'
            | '\u{007f}'
            | '\u{0080}'..='\u{009f}'
            | '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// A CR that does not end a line moves the cursor back to its start, and the
/// text after it overwrites the text before it.
fn is_lone_cr(c: char, next: Option<char>) -> bool {
    c == '\r' && next != Some('\n')
}

/// Whether `strip_controls` would change `text`.
fn is_dirty(text: &str) -> bool {
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if is_stripped(c) || is_lone_cr(c, chars.peek().copied()) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::{json, strip_controls};
    use std::borrow::Cow;

    #[test]
    fn c0_del_and_c1_go_and_tab_lf_crlf_stay() {
        let raw = "a\u{0000}b\tc\nd\r\ne\u{000b}f\u{001b}[2Jg\u{007f}h\u{009b}2Ji";
        assert_eq!(strip_controls(raw).as_ref(), "ab\tc\nd\r\nef[2Jgh2Ji");
        assert_eq!(strip_controls("\u{0080}x\u{009f}").as_ref(), "x");
    }

    /// `error\rOK` would show `OKror`, or `OK` after enough spaces.
    #[test]
    fn a_cr_that_does_not_end_a_line_goes() {
        assert_eq!(strip_controls("error\rOK").as_ref(), "errorOK");
        assert_eq!(strip_controls("error\r").as_ref(), "error");
        assert_eq!(strip_controls("a\r\r\nb").as_ref(), "a\r\nb");
        assert_eq!(strip_controls("a\r\u{001b}b").as_ref(), "ab");
        let cleaned = json(serde_json::json!({"re\rsult": "error\rOK"}));
        assert_eq!(cleaned, serde_json::json!({"result": "errorOK"}));
    }

    #[test]
    fn unicode_direction_controls_go_and_other_text_stays() {
        for c in [
            '\u{061c}', '\u{200e}', '\u{200f}', '\u{202a}', '\u{202e}', '\u{2066}', '\u{2069}',
        ] {
            assert_eq!(strip_controls(&format!("a{c}b")).as_ref(), "ab", "{c:?}");
        }
        let text = "Zürich, שלום, 東京, 👩\u{200d}💻";
        assert!(matches!(strip_controls(text), Cow::Borrowed(_)));
    }

    #[test]
    fn text_without_those_bytes_is_left_alone() {
        let text = "ordinary\tline\r\n";
        assert!(matches!(strip_controls(text), Cow::Borrowed(_)));
        assert_eq!(strip_controls(text).as_ref(), text);
    }

    #[test]
    fn nested_strings_are_stripped_and_numbers_are_not() {
        let value = serde_json::json!({
            "name": "a\u{001b}b",
            "n": 1,
            "list": ["\u{007f}x"]
        });
        let cleaned = json(value);
        assert_eq!(cleaned["name"], "ab");
        assert_eq!(cleaned["n"], 1);
        assert_eq!(cleaned["list"][0], "x");
    }
}
