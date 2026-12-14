use std::collections::HashMap;

use schemars::JsonSchema;
use serde::Serialize;

use crate::ScriptInputContext;
use crate::discovery::{FieldResolution, ParsedField, ParsedPayload, PayloadEncoding};
use crate::grammar::{self, Encoding};
use crate::model::{ComposeRequest, CriteriaInput, Diagnostic, DispatchKind, Severity};

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct MacroInvocation {
    pub target: String,
    pub parameters: ParsedPayload,
    pub criteria: ParsedPayload,
}

pub(crate) fn is_dynamic_macro(line: &str) -> bool {
    let mut segments = line.split('|');
    let Some(device) = segments.next() else {
        return false;
    };
    let Some(function) = segments.next() else {
        return false;
    };
    device.eq_ignore_ascii_case("MACRO") && !function.eq_ignore_ascii_case("RUN")
}

pub(crate) fn dispatch_kind(line: &str) -> DispatchKind {
    if is_dynamic_macro(line) {
        DispatchKind::MacroInvocation
    } else {
        DispatchKind::CatalogFunction
    }
}

pub(crate) fn validate_macro_dispatch(
    line: &str,
    _context: &ScriptInputContext,
) -> Vec<Diagnostic> {
    let segments: Vec<_> = line.split('|').collect();
    let mut diagnostics = Vec::new();
    if !crate::is_supported_line_width(segments.len()) {
        diagnostics.push(grammar::diagnostic(
            "line",
            "field_count",
            "expected 7 or 8 pipe-delimited fields: device|function|params|criteria|timeout|pass|fail[|error_code]",
            Severity::Error,
        ));
        return diagnostics;
    }
    let (timeout, timeout_overflowed) = if segments[4].bytes().all(|byte| byte.is_ascii_digit()) {
        match segments[4].parse::<u64>() {
            Ok(timeout) => (timeout, false),
            Err(_) => (0, true),
        }
    } else {
        (0, false)
    };
    let request = ComposeRequest {
        device: segments[0].into(),
        function: segments[1].into(),
        device_scope: None,
        params: Default::default(),
        criteria: CriteriaInput::default(),
        param_sections: Vec::new(),
        criteria_sections: Vec::new(),
        timeout,
        pass_path: Some(segments[5].into()),
        fail_path: Some(segments[6].into()),
        error_code: segments.get(7).map(ToString::to_string),
    };
    diagnostics.extend(grammar::fixed_issues(&request, Some(2), timeout_overflowed));
    if request.function.trim().is_empty() {
        diagnostics.push(grammar::diagnostic(
            "function",
            "required",
            "a nonempty MACRO target is required",
            Severity::Error,
        ));
    }
    parse_macro_payload(segments[2], false, &mut diagnostics);
    parse_macro_payload(segments[3], true, &mut diagnostics);
    diagnostics.push(
        grammar::diagnostic(
            "function",
            "macro_definition_unavailable",
            "dynamic MACRO target semantics require MACRO_LIST.ini bundle context",
            Severity::Incomplete,
        )
        .suggested_tool("validate_ini_bundle")
        .suggested_action(
            "Supply MAIN_FLOW.ini, MACRO_LIST.ini, and any referenced setting/spec files.",
        ),
    );
    diagnostics
}

pub(crate) fn parse_invocation(line: &str) -> Option<MacroInvocation> {
    let segments: Vec<_> = line.split('|').collect();
    if !is_dynamic_macro(line) || !crate::is_supported_line_width(segments.len()) {
        return None;
    }
    let mut diagnostics = Vec::new();
    Some(MacroInvocation {
        target: segments[1].into(),
        parameters: parse_macro_payload(segments[2], false, &mut diagnostics),
        criteria: parse_macro_payload(segments[3], true, &mut diagnostics),
    })
}

fn parse_macro_payload(
    raw: &str,
    criterion: bool,
    diagnostics: &mut Vec<Diagnostic>,
) -> ParsedPayload {
    let mut payload = ParsedPayload {
        raw: raw.into(),
        encoding: PayloadEncoding::Empty,
        fields: Vec::new(),
        section_references: Vec::new(),
    };
    if raw.is_empty() {
        return payload;
    }
    if raw == "NULL" {
        payload.encoding = PayloadEncoding::Null;
        return payload;
    }
    payload.encoding = PayloadEncoding::Named;
    let (assignments, section_references) = grammar::split_section_references(raw);
    payload.section_references = section_references;
    grammar::parse_fields(&assignments, &[], Encoding::Named, criterion, diagnostics);
    let prefix = if criterion { "criteria" } else { "params" };
    let mut casefolded_names = HashMap::new();
    for assignment in raw.split('&') {
        let Some((name, _)) = assignment.split_once('=') else {
            continue;
        };
        if name.trim().is_empty() {
            continue;
        }
        if let Some(previous) = casefolded_names.insert(name.to_ascii_lowercase(), name)
            && previous != name
        {
            diagnostics.push(grammar::diagnostic(
                &format!("{prefix}.{name}"),
                "duplicate_key",
                "duplicate assignment key (case-insensitive)",
                Severity::Error,
            ));
        }
    }
    for assignment in raw.split('&') {
        let Some((name, value)) = assignment.split_once('=') else {
            continue;
        };
        if name.trim().is_empty() || value.is_empty() || value.contains('=') {
            continue;
        }
        grammar::validate_references(value, &format!("{prefix}.{name}"), diagnostics);
        if value.contains(['\r', '\n']) {
            diagnostics.push(grammar::diagnostic(
                &format!("{prefix}.{name}"),
                "invalid_value",
                "empty values or reserved delimiters are not allowed",
                Severity::Error,
            ));
        }
        payload.fields.push(ParsedField {
            name: name.into(),
            value: value.into(),
            linked: false,
            resolution: FieldResolution::Missing,
            definition: None,
        });
    }
    payload
}
