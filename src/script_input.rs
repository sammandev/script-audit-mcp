use schemars::JsonSchema;
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum InputKind {
    ScriptLine,
    QuotedScript,
    IniAssignment,
    IniFragment,
    CommentedLine,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Extraction {
    Exact,
    None,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ScriptInputContext {
    pub kind: InputKind,
    pub original: String,
    pub row_label: Option<String>,
    pub section_header: Option<String>,
    pub comment: Option<String>,
    pub effective_line: String,
    pub extraction: Extraction,
}

impl ScriptInputContext {
    fn exact(kind: InputKind, original: &str, effective_line: &str) -> Self {
        Self {
            kind,
            original: original.into(),
            row_label: None,
            section_header: None,
            comment: None,
            effective_line: effective_line.into(),
            extraction: Extraction::Exact,
        }
    }

    fn unknown(original: &str) -> Self {
        Self {
            kind: InputKind::Unknown,
            original: original.into(),
            row_label: None,
            section_header: None,
            comment: None,
            effective_line: String::new(),
            extraction: Extraction::None,
        }
    }
}

pub(crate) fn classify_input(original: &str) -> ScriptInputContext {
    let trimmed = original.trim();
    if is_comment(trimmed) && !trimmed.contains(['\r', '\n']) {
        return ScriptInputContext::exact(InputKind::CommentedLine, original, trimmed);
    }
    if !trimmed.contains(['\r', '\n']) {
        if let Some(inner) = strip_outer_quotes(trimmed) {
            if looks_like_script(inner) {
                return ScriptInputContext::exact(InputKind::QuotedScript, original, inner);
            }
            return ScriptInputContext::unknown(original);
        }
        if let Some((label, line)) = parse_assignment(trimmed)
            && looks_like_script(line)
        {
            let mut context = ScriptInputContext::exact(InputKind::IniAssignment, original, line);
            context.row_label = Some(label.into());
            return context;
        }
        if looks_like_unterminated_assignment(trimmed) {
            return ScriptInputContext::unknown(original);
        }
        if looks_like_script(trimmed) {
            return ScriptInputContext::exact(InputKind::ScriptLine, original, trimmed);
        }
    }
    let fragment = classify_ini_fragment(original, trimmed);
    if fragment.kind != InputKind::Unknown {
        return fragment;
    }
    if looks_like_raw_script(trimmed) {
        return ScriptInputContext::exact(InputKind::ScriptLine, original, trimmed);
    }
    fragment
}

fn classify_ini_fragment(original: &str, trimmed: &str) -> ScriptInputContext {
    let mut section_header = None;
    let mut comments = Vec::new();
    let mut assignment = None;
    let mut saw_nonblank = false;
    for raw in trimmed.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        saw_nonblank = true;
        if is_comment(line) {
            comments.push(line.to_string());
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if section_header.replace(line.to_string()).is_some() {
                return ScriptInputContext::unknown(original);
            }
            continue;
        }
        let Some(parsed) = parse_assignment(line) else {
            return ScriptInputContext::unknown(original);
        };
        if assignment.replace(parsed).is_some() {
            return ScriptInputContext::unknown(original);
        }
    }
    let Some((label, line)) = assignment else {
        if saw_nonblank {
            return ScriptInputContext::unknown(original);
        }
        return ScriptInputContext::unknown(original);
    };
    if !looks_like_script(line) {
        return ScriptInputContext::unknown(original);
    }
    let mut context = ScriptInputContext::exact(
        if section_header.is_some() {
            InputKind::IniFragment
        } else {
            InputKind::IniAssignment
        },
        original,
        line,
    );
    context.row_label = Some(label.into());
    context.section_header = section_header;
    context.comment = (!comments.is_empty()).then(|| comments.join("\n"));
    context
}

fn is_comment(line: &str) -> bool {
    line.starts_with(';') || line.starts_with("//")
}

fn looks_like_script(line: &str) -> bool {
    !line.contains(['\r', '\n']) && has_script_prefix(line)
}

fn looks_like_raw_script(line: &str) -> bool {
    has_script_prefix(line)
        && !line
            .lines()
            .any(|line| parse_assignment(line.trim()).is_some())
}

fn has_script_prefix(line: &str) -> bool {
    let mut fields = line.split('|');
    let Some(device) = fields.next() else {
        return false;
    };
    let Some(function) = fields.next() else {
        return false;
    };
    let valid_device = !device.is_empty()
        && device.trim() == device
        && !device.contains(['\r', '\n', '"', '[', ']', '=', ';'])
        && device.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(character, ' ' | '_' | '-' | '.' | '#' | ':')
        });
    let valid_function = !function.is_empty()
        && !function.contains(char::is_whitespace)
        && function.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.' | '#' | ':')
        });
    valid_device
        && valid_function
        && (device
            .chars()
            .any(|character| character.is_ascii_uppercase())
            || function
                .chars()
                .any(|character| character.is_ascii_uppercase()))
}

fn looks_like_unterminated_assignment(line: &str) -> bool {
    line.split_once('=').is_some_and(|(prefix, value)| {
        !prefix.contains('|') && !prefix.trim().is_empty() && value.trim_start().starts_with('"')
    })
}

fn strip_outer_quotes(line: &str) -> Option<&str> {
    let inner = line.strip_prefix('"')?;
    inner.strip_suffix('"')
}

fn parse_assignment(line: &str) -> Option<(&str, &str)> {
    let (label, raw) = line.split_once('=')?;
    let label = label.trim();
    let line = strip_outer_quotes(raw.trim())?;
    (!label.is_empty() && !label.contains('|')).then_some((label, line))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCRIPT: &str = "MACRO|TX_MULTI_VERIFICATION|BAND=6G&STANDARD=11AG&FREQ=6115&BW=20&DATA_RATE=OFDM6&TX_TARGET_POWER=*V:6G_TX_TARGET-11AG_BW20_OFDM6_POWER#|Criteria=6G_TX_11AG_OFDM6_SPEC|500000|QUIT|FAIL";

    #[test]
    fn script_input_preserves_raw_script_line() {
        let context = classify_input(SCRIPT);

        assert_eq!(context.kind, InputKind::ScriptLine);
        assert_eq!(context.original, SCRIPT);
        assert_eq!(context.effective_line, SCRIPT);
        assert_eq!(context.extraction, Extraction::Exact);
    }

    #[test]
    fn script_input_preserves_malformed_width_candidate() {
        let input = "SSH|OPEN|host@echo|NULL|500";
        let context = classify_input(input);

        assert_eq!(context.kind, InputKind::ScriptLine);
        assert_eq!(context.effective_line, input);
    }

    #[test]
    fn script_input_extracts_quoted_script() {
        let input = format!("\"{SCRIPT}\"");
        let context = classify_input(&input);

        assert_eq!(context.kind, InputKind::QuotedScript);
        assert_eq!(context.effective_line, SCRIPT);
    }

    #[test]
    fn script_input_extracts_ini_assignment() {
        let input = format!("6115_11AG_BW20_OFDM6 = \"{SCRIPT}\"");
        let context = classify_input(&input);

        assert_eq!(context.kind, InputKind::IniAssignment);
        assert_eq!(context.row_label.as_deref(), Some("6115_11AG_BW20_OFDM6"));
        assert_eq!(context.effective_line, SCRIPT);
    }

    #[test]
    fn script_input_extracts_section_comment_and_assignment() {
        let input = format!(
            "[TX_6G_11AG_BW20_OFDM6#ErrCode:TX_VERIFY]\r\n; // ----- 11AG OFDM6 CH33 -----\r\n6115_11AG_BW20_OFDM6 = \"{SCRIPT}\""
        );
        let context = classify_input(&input);

        assert_eq!(context.kind, InputKind::IniFragment);
        assert_eq!(
            context.section_header.as_deref(),
            Some("[TX_6G_11AG_BW20_OFDM6#ErrCode:TX_VERIFY]")
        );
        assert_eq!(
            context.comment.as_deref(),
            Some("; // ----- 11AG OFDM6 CH33 -----")
        );
        assert_eq!(context.row_label.as_deref(), Some("6115_11AG_BW20_OFDM6"));
        assert_eq!(context.effective_line, SCRIPT);
    }

    #[test]
    fn script_input_rejects_multiple_executable_assignments() {
        let input = format!("A = \"{SCRIPT}\"\nB = \"{SCRIPT}\"");
        let context = classify_input(&input);

        assert_eq!(context.kind, InputKind::Unknown);
        assert_eq!(context.extraction, Extraction::None);
        assert!(context.effective_line.is_empty());
    }

    #[test]
    fn script_input_preserves_two_field_script_candidate() {
        let input = "SSH|OPEN";
        let context = classify_input(input);

        assert_eq!(context.kind, InputKind::ScriptLine);
        assert_eq!(context.effective_line, input);
    }

    #[test]
    fn script_input_rejects_ambiguous_prose() {
        for input in [
            "Explain this prose | with a quoted \"SCRIPT\" value",
            "first | second | third | fourth | fifth",
            "[A|B|C|D|E]",
        ] {
            let context = classify_input(input);

            assert_eq!(context.kind, InputKind::Unknown, "{input}");
            assert!(context.effective_line.is_empty(), "{input}");
        }
    }

    #[test]
    fn script_input_rejects_unterminated_assignment_quote() {
        let context = classify_input(&format!("ROW = \"{SCRIPT}"));

        assert_eq!(context.kind, InputKind::Unknown);
        assert!(context.effective_line.is_empty());
    }
}
