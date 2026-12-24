//! Server text is printed on a terminal. C0 controls other than tab, LF and
//! CR, plus DEL and the C1 range, are how a BMC rewrites that terminal, sets
//! the window title, or on some terminals writes the clipboard.
//!
//! The UART byte stream does not come through here. That path is a
//! passthrough, and stripping it would change what the node actually sent.

use std::borrow::Cow;

use serde_json::Value;

/// Drop C0 except tab, LF and CR, and drop DEL and C1.
pub(crate) fn strip_controls(text: &str) -> Cow<'_, str> {
    if !text.chars().any(is_stripped) {
        return Cow::Borrowed(text);
    }
    Cow::Owned(text.chars().filter(|c| !is_stripped(*c)).collect())
}

/// The same rules, applied to every string in a JSON value, keys included.
pub(crate) fn json(mut value: Value) -> Value {
    strip_value(&mut value);
    value
}

fn strip_value(value: &mut Value) {
    match value {
        Value::String(text) => {
            if text.chars().any(is_stripped) {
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
            let dirty: Vec<String> = map
                .keys()
                .filter(|key| key.chars().any(is_stripped))
                .cloned()
                .collect();
            for key in dirty {
                if let Some(child) = map.remove(&key) {
                    map.insert(strip_controls(&key).into_owned(), child);
                }
            }
        }
        _ => {}
    }
}

/// U+0000–U+001F except tab, LF and CR; U+007F; U+0080–U+009F.
fn is_stripped(c: char) -> bool {
    matches!(
        c,
        '\u{0000}'..='\u{0008}'
            | '\u{000b}'
            | '\u{000c}'
            | '\u{000e}'..='\u{001f}'
            | '\u{007f}'
            | '\u{0080}'..='\u{009f}'
    )
}

#[cfg(test)]
mod tests {
    use super::{json, strip_controls};
    use std::borrow::Cow;

    #[test]
    fn c0_del_and_c1_go_and_tab_lf_cr_stay() {
        let raw = "a\u{0000}b\tc\nd\re\u{000b}f\u{001b}[2Jg\u{007f}h\u{009b}2Ji";
        assert_eq!(strip_controls(raw).as_ref(), "ab\tc\nd\ref[2Jgh2Ji");
        assert_eq!(strip_controls("\u{0080}x\u{009f}").as_ref(), "x");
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
