use std::{
    cell::OnceCell,
    collections::{BTreeMap, HashMap},
    sync::LazyLock,
};

use regex::Regex;

use crate::model::{
    AuditedGrammar, ComposeRequest, ComposeResult, CriteriaInput, Definition, Diagnostic, Field,
    Function, FunctionSchema, Severity, Value,
};
use crate::{Error, Result};

pub(crate) const NULL_CRITERION: &str = "NULL";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Encoding {
    Raw,
    Named,
}

#[derive(Clone, Copy)]
pub(crate) struct BundlePayloads {
    parameters: Encoding,
    criteria: Option<Encoding>,
    parameter_keys: &'static [&'static str],
    criteria_keys: &'static [&'static str],
    section_expansion: [bool; 2],
}

impl BundlePayloads {
    fn uniform(encoding: Encoding) -> Self {
        Self {
            parameters: encoding,
            criteria: Some(encoding),
            parameter_keys: &[],
            criteria_keys: &[],
            section_expansion: [true, true],
        }
    }

    pub(crate) fn encoding(self, criteria: bool) -> Option<Encoding> {
        if criteria {
            self.criteria
        } else {
            Some(self.parameters)
        }
    }

    pub(crate) fn iplas_project() -> Self {
        Self {
            parameters: Encoding::Named,
            criteria: None,
            parameter_keys: &["Project", "TSP"],
            criteria_keys: &[],
            section_expansion: [false, false],
        }
    }

    pub(crate) fn osp_proxy() -> Self {
        Self {
            parameters: Encoding::Named,
            criteria: Some(Encoding::Named),
            parameter_keys: &["FREQ", "ANT", "DUT_ID", "OSP_SWITCH"],
            criteria_keys: &["POWER_SPEC", "RETRY", "POWER_SHIFT"],
            section_expansion: [true, false],
        }
    }
}

pub(crate) fn bundle_validation_payloads(function: &Function) -> Option<BundlePayloads> {
    if function.source == "BUILT-IN"
        && function.interface.eq_ignore_ascii_case("TEST PROGRAM")
        && function.name.eq_ignore_ascii_case("CMD_PING")
    {
        return Some(BundlePayloads {
            parameters: Encoding::Raw,
            criteria: Some(Encoding::Named),
            parameter_keys: &[],
            criteria_keys: &["PassN", "TTL", "Connect"],
            section_expansion: [false, false],
        });
    }
    uniform_bundle_payloads(function)
}

fn uniform_bundle_payloads(function: &Function) -> Option<BundlePayloads> {
    bundle_profile(function).map(BundlePayloads::uniform)
}

pub(crate) fn profile(function: &Function) -> Option<Encoding> {
    if let Some(grammar) = &function.audited_grammar {
        return (grammar.scope == "line")
            .then(|| audited_encoding(function, grammar))
            .flatten();
    }
    if function.source == "BUILT-IN"
        && function.interface == "SSH"
        && matches!(
            function.name.as_str(),
            "OPEN" | "CLOSE" | "SENDSTR" | "SENDSTR_AND_WAITSTR" | "WAITSTR"
        )
        && function.convention == Some(1)
    {
        Some(Encoding::Raw)
    } else if function.source == "DLL"
        && function.interface == "WIFI_TEST"
        && function.name == "TX_MULTI_VERIFICATION"
        && function.convention == Some(2)
    {
        Some(Encoding::Named)
    } else {
        None
    }
}

pub(crate) fn diagnostic(
    field: &str,
    code: &str,
    message: impl Into<String>,
    severity: Severity,
) -> Diagnostic {
    Diagnostic {
        field: field.into(),
        code: code.into(),
        message: message.into(),
        severity,
        expected: None,
        actual: None,
        suggested_tool: None,
        suggested_action: None,
    }
}

/// The encoding an audited catalog row grants, provided the function's
/// convention matches it (raw lines are convention 1, named lines 2).
fn audited_encoding(function: &Function, grammar: &AuditedGrammar) -> Option<Encoding> {
    match (grammar.encoding.as_str(), function.convention) {
        ("raw", Some(1)) => Some(Encoding::Raw),
        ("named", Some(2)) => Some(Encoding::Named),
        _ => None,
    }
}

pub(crate) fn bundle_profile(function: &Function) -> Option<Encoding> {
    if let Some(grammar) = &function.audited_grammar {
        return matches!(grammar.scope.as_str(), "line" | "bundle")
            .then(|| audited_encoding(function, grammar))
            .flatten();
    }
    profile(function).or_else(|| {
        (function.source == "DLL"
            && ((function.interface == "WIFI_TEST"
                && matches!(
                    function.name.as_str(),
                    "RX_VERIFY_PER" | "BRCM_RSSI_CALIBRATION" | "DUT_INITIALIZE"
                ))
                || (function.interface == "IOT"
                    && matches!(
                        function.name.as_str(),
                        "DUT_INSERT" | "TX_MULTI_VERIFY" | "RX_VERIFY_PER"
                    )))
            && function.convention == Some(2))
        .then_some(Encoding::Named)
    })
}

pub(crate) fn support_issues(schema: &FunctionSchema) -> Vec<Diagnostic> {
    support_issues_for(schema, SupportMode::Line)
}

enum SupportMode<'a> {
    Line,
    Listing(&'a mut LineSyntaxCache),
    Bundle(&'a BundleGrammar),
}

pub(crate) struct BundleGrammar {
    payloads: Option<BundlePayloads>,
    support_issues: Vec<Diagnostic>,
    parameters: FieldSyntaxes,
    criteria: FieldSyntaxes,
}

type FieldSyntaxes = HashMap<String, FieldSyntax>;

impl BundleGrammar {
    pub(crate) fn new(schema: &FunctionSchema) -> Self {
        Self::with_payloads(schema, uniform_bundle_payloads(&schema.function))
    }

    pub(crate) fn with_payloads(schema: &FunctionSchema, payloads: Option<BundlePayloads>) -> Self {
        let syntax = |fields: &[Field]| {
            fields
                .iter()
                .filter(|field| field.definition.is_some())
                .map(|field| (field.name.clone(), FieldSyntax::default()))
                .collect()
        };
        let mut grammar = Self {
            payloads,
            support_issues: Vec::new(),
            parameters: syntax(&schema.parameters),
            criteria: syntax(&schema.criteria),
        };
        grammar.support_issues = support_issues_for(schema, SupportMode::Bundle(&grammar));
        grammar
    }

    pub(crate) fn encoding(&self) -> Option<Encoding> {
        self.payloads
            .filter(|payloads| Some(payloads.parameters) == payloads.criteria)
            .map(|payloads| payloads.parameters)
    }

    pub(crate) fn field_encoding(&self, criteria: bool) -> Option<Encoding> {
        self.payloads
            .and_then(|payloads| payloads.encoding(criteria))
    }

    pub(crate) fn allows_section_expansion(&self, criteria: bool) -> bool {
        self.payloads
            .is_none_or(|payloads| payloads.section_expansion[usize::from(criteria)])
    }

    pub(crate) fn support_issues(&self) -> &[Diagnostic] {
        &self.support_issues
    }

    pub(crate) fn payload_support_issues<'a>(
        &'a self,
        schema: &'a FunctionSchema,
        parameters: &'a str,
        criteria: &'a str,
    ) -> impl Iterator<Item = Diagnostic> + 'a {
        self.support_issues
            .iter()
            .filter(move |issue| {
                let Some((prefix, name)) = issue.field.split_once('.') else {
                    return true;
                };
                let (fields, raw) = match prefix {
                    "params" => (&schema.parameters, parameters),
                    "criteria" => (&schema.criteria, criteria),
                    _ => return true,
                };
                if self.field_encoding(prefix == "criteria") != Some(Encoding::Named) {
                    return true;
                }
                fields
                    .iter()
                    .find(|field| field.name == name)
                    .is_none_or(|field| {
                        field.required
                            || raw.split('&').any(|assignment| {
                                assignment.split_once('=').map_or_else(
                                    || assignment.contains('*'),
                                    |(key, _)| key == name || key.contains('*'),
                                )
                            })
                    })
            })
            .cloned()
    }

    pub(crate) fn emit_fields(
        &self,
        fields: &[Field],
        values: &BTreeMap<String, Value>,
        encoding: Encoding,
        criteria: bool,
        issues: &mut Vec<Diagnostic>,
    ) {
        emit_fields_with_syntax(
            fields,
            values,
            encoding,
            criteria,
            issues,
            Some(self.syntax(criteria)),
        );
    }

    fn syntax(&self, criteria: bool) -> &FieldSyntaxes {
        if criteria {
            &self.criteria
        } else {
            &self.parameters
        }
    }
}

fn support_issues_for(schema: &FunctionSchema, mut mode: SupportMode<'_>) -> Vec<Diagnostic> {
    let bundle = matches!(mode, SupportMode::Bundle(_));
    let mut issues = Vec::new();
    let payloads = match &mode {
        SupportMode::Line | SupportMode::Listing(_) => {
            profile(&schema.function).map(BundlePayloads::uniform)
        }
        SupportMode::Bundle(grammar) => grammar.payloads,
    };
    let Some(payloads) = payloads else {
        return vec![diagnostic(
            "function",
            "unsupported_grammar",
            "no audited grammar profile for this function",
            Severity::Incomplete,
        )];
    };
    if payloads.parameters == Encoding::Raw && schema.parameters.len() != 1 {
        issues.push(diagnostic(
            "params",
            "unsupported_grammar",
            "the raw parameter profile requires one payload definition",
            Severity::Incomplete,
        ));
    }
    for (prefix, fields) in [
        ("params", &schema.parameters),
        ("criteria", &schema.criteria),
    ] {
        let Some(encoding) = payloads.encoding(prefix == "criteria") else {
            continue;
        };
        let corpus_keys = if prefix == "criteria" {
            payloads.criteria_keys
        } else {
            payloads.parameter_keys
        };
        if encoding == Encoding::Raw && fields.len() > 1 {
            issues.push(diagnostic(
                prefix,
                "unsupported_grammar",
                "raw profile requires at most one linked definition",
                Severity::Incomplete,
            ));
        }
        for field in fields {
            let key = format!("{prefix}.{}", field.name);
            let initializer_key = bundle
                && schema.function.interface == "WIFI_TEST"
                && schema.function.name == "DUT_INITIALIZE"
                && if prefix == "criteria" {
                    field.name == "DYNAMIC_SHELL_SCRIPT"
                } else {
                    matches!(
                        field.name.as_str(),
                        "PROJECT" | "WL_INTERFACE" | "TEST_CASE"
                    )
                };
            let tx_criterion_key = bundle
                && prefix == "criteria"
                && schema.function.interface == "WIFI_TEST"
                && schema.function.name == "TX_MULTI_VERIFICATION"
                && matches!(
                    field.name.as_str(),
                    "MASK" | "FREQ_ERROR" | "LO_LEAKAGE" | "CSV_TAG"
                );
            let bundle_key = initializer_key
                || tx_criterion_key
                || bundle
                    && if prefix == "criteria" {
                        matches!(field.name.as_str(), "EVM" | "PER" | "RSSI")
                            || (schema.function.interface == "IOT"
                                && field.name == "FREQ_ERROR_KHZ")
                    } else {
                        matches!(
                            field.name.as_str(),
                            "BAND" | "DATA_RATE" | "FRAME_COUNT" | "RX_TARGET_POWER"
                        ) || (schema.function.interface == "IOT"
                            && matches!(field.name.as_str(), "TECH" | "DUT_NAME" | "DUT_CASE"))
                    };
            let audited_key = schema.function.audited_grammar.as_ref().map(|grammar| {
                grammar.script_keys.iter().any(|audit| {
                    audit.criterion == (prefix == "criteria")
                        && audit.name == field.name
                        && (audit.scope == "line" || (bundle && audit.scope == "bundle"))
                })
            });
            if encoding == Encoding::Named
                && !corpus_keys.contains(&field.name.as_str())
                && !audited_key.unwrap_or_else(|| {
                    corpus_keys.is_empty()
                        && (known_key(&field.name, prefix == "criteria") || bundle_key)
                })
            {
                issues.push(diagnostic(
                    &key,
                    "unsupported_grammar",
                    "dictionary-to-script key mapping has not been audited",
                    Severity::Incomplete,
                ));
            }
            let Some(definition) = &field.definition else {
                issues.push(diagnostic(
                    &key,
                    "missing_definition",
                    "linked definition is missing",
                    Severity::Incomplete,
                ));
                continue;
            };
            if !matches!(
                definition.kind.as_str(),
                "string" | "int" | "double" | "list[int]"
            ) {
                issues.push(diagnostic(
                    &key,
                    "unsupported_type",
                    format!("unsupported type: {}", definition.kind),
                    Severity::Incomplete,
                ));
            }
            if !matches!(definition.cardinality.as_str(), "SINGLE" | "MULTIPLE") {
                issues.push(diagnostic(
                    &key,
                    "unsupported_cardinality",
                    "cardinality must be SINGLE or MULTIPLE",
                    Severity::Incomplete,
                ));
            }
            let local = FieldSyntax::default();
            let (pattern_error, allowed_error) = match &mut mode {
                SupportMode::Line => local.errors(definition),
                SupportMode::Listing(cache) => cache.errors(definition),
                SupportMode::Bundle(grammar) => grammar
                    .syntax(prefix == "criteria")
                    .get(&field.name)
                    .unwrap_or(&local)
                    .errors(definition),
            };
            if let Some(message) = pattern_error {
                issues.push(diagnostic(
                    &key,
                    "unsupported_pattern",
                    message,
                    Severity::Incomplete,
                ));
            }
            if let Some(message) = allowed_error {
                issues.push(diagnostic(
                    &key,
                    "unsupported_constraint",
                    message,
                    Severity::Incomplete,
                ));
            }
        }
    }
    issues
}

fn known_key(name: &str, criterion: bool) -> bool {
    if criterion {
        name == "POWER"
    } else {
        matches!(name, "ANT" | "STANDARD" | "FREQ" | "BW" | "TX_TARGET_POWER")
    }
}

pub(crate) fn parse_fields(
    raw: &str,
    fields: &[Field],
    encoding: Encoding,
    criteria: bool,
    issues: &mut Vec<Diagnostic>,
) -> BTreeMap<String, Value> {
    let mut values = BTreeMap::new();
    if raw.is_empty() {
        return values;
    }
    let prefix = if criteria { "criteria" } else { "params" };
    if encoding == Encoding::Raw {
        if let Some(field) = fields.first() {
            values.insert(field.name.clone(), parsed_value(raw, Some(field)));
        } else {
            issues.push(diagnostic(
                prefix,
                "unexpected_value",
                "no input is linked to this field",
                Severity::Error,
            ));
        }
        return values;
    }
    for assignment in raw.split('&') {
        let Some((name, value)) = assignment.split_once('=') else {
            issues.push(diagnostic(
                prefix,
                "invalid_assignment",
                "expected key=value assignments joined by &",
                Severity::Error,
            ));
            continue;
        };
        if name.trim().is_empty() || name.trim() != name || value.is_empty() || value.contains('=')
        {
            issues.push(diagnostic(
                prefix,
                "invalid_assignment",
                "assignment keys and values must be nonempty and unambiguous",
                Severity::Error,
            ));
        }
        let field = fields.iter().find(|field| field.name == name);
        if values
            .insert(name.to_string(), parsed_value(value, field))
            .is_some()
        {
            issues.push(diagnostic(
                &format!("{prefix}.{name}"),
                "duplicate_key",
                "duplicate assignment key",
                Severity::Error,
            ));
        }
    }
    values
}

fn parsed_value(raw: &str, field: Option<&Field>) -> Value {
    let multi = field
        .and_then(|field| field.definition.as_ref())
        .is_some_and(|definition| {
            definition.cardinality == "MULTIPLE" || definition.kind == "list[int]"
        });
    if multi {
        Value::Multiple(raw.split(',').map(str::to_string).collect())
    } else {
        Value::Single(raw.to_string())
    }
}

pub(crate) const ERROR_CODE_FORMAT_MESSAGE: &str = "Optional error code must use ErrCode:<value>, ErrCODE:<value>, or ERRCODE:<value> with a nonempty value.";

pub(crate) fn is_valid_error_code(code: &str) -> bool {
    code.split_once(':').is_some_and(|(key, value)| {
        matches!(key, "ErrCode" | "ErrCODE" | "ERRCODE") && !value.trim().is_empty()
    })
}

pub(crate) fn fixed_issues(
    request: &ComposeRequest,
    convention: Option<i64>,
    timeout_overflowed: bool,
) -> Vec<Diagnostic> {
    let mut issues = Vec::new();
    if request.timeout == 0 {
        issues.push(diagnostic(
            "timeout",
            "invalid_timeout",
            if timeout_overflowed {
                format!("timeout is too large; maximum is {} milliseconds", u64::MAX)
            } else {
                "timeout must be positive integer milliseconds".to_string()
            },
            Severity::Error,
        ));
    }
    for (key, value) in [
        ("device", Some(request.device.as_str())),
        ("function", Some(request.function.as_str())),
        ("pass_path", request.pass_path.as_deref()),
        ("fail_path", request.fail_path.as_deref()),
        ("error_code", request.error_code.as_deref()),
    ] {
        if let Some(value) = value
            && value.contains(['|', '\r', '\n'])
        {
            issues.push(diagnostic(
                key,
                "reserved_character",
                "pipes and line breaks are not allowed",
                Severity::Error,
            ));
        }
    }
    if let Some(code) = request.error_code.as_deref()
        && !is_valid_error_code(code)
    {
        issues.push(diagnostic(
            "error_code",
            "error_code_format",
            ERROR_CODE_FORMAT_MESSAGE,
            Severity::Error,
        ));
    }
    match convention {
        Some(1 | 2) => {
            for (key, value) in [
                ("pass_path", &request.pass_path),
                ("fail_path", &request.fail_path),
            ] {
                if value.as_ref().is_none_or(|value| value.trim().is_empty()) {
                    issues.push(diagnostic(
                        key,
                        "required",
                        "a nonempty flow target is required",
                        Severity::Error,
                    ));
                }
            }
        }
        _ => issues.push(diagnostic(
            "function",
            "unsupported_convention",
            "function convention is missing or unsupported",
            Severity::Incomplete,
        )),
    }
    issues
}

pub(crate) fn compose(
    schema: &FunctionSchema,
    request: &ComposeRequest,
    timeout_overflowed: bool,
) -> Result<ComposeResult> {
    let mut issues = fixed_issues(request, schema.function.convention, timeout_overflowed);
    issues.extend(schema.diagnostics.iter().cloned());
    let encoding = profile(&schema.function);
    for (sections, prefix) in [
        (&request.param_sections, "params.sections"),
        (&request.criteria_sections, "criteria.sections"),
    ] {
        if sections.is_empty() {
            continue;
        }
        if encoding != Some(Encoding::Named) {
            issues.push(diagnostic(
                prefix,
                "invalid_shape",
                "whole-section references require a named key=value profile",
                Severity::Error,
            ));
            continue;
        }
        for section in sections {
            issues.push(if is_section_reference(section) {
                diagnostic(
                    prefix,
                    "section_reference_unchecked",
                    format!("{section} preserved; its keys and values are unchecked"),
                    Severity::Warning,
                )
            } else {
                diagnostic(
                    prefix,
                    "invalid_reference",
                    "expected one whole-section reference such as *V:Section#",
                    Severity::Error,
                )
            });
        }
    }
    let parameters = if let Some(encoding) = encoding {
        let fields = section_fields(
            &schema.parameters,
            &request.params,
            &request.param_sections,
            "params",
            &mut issues,
        );
        let emitted = emit_fields(&fields, &request.params, encoding, false, &mut issues);
        with_sections(&request.param_sections, emitted)
    } else {
        String::new()
    };
    let criteria = match (&request.criteria, encoding) {
        (CriteriaInput::Named(values), Some(encoding)) => {
            let fields = section_fields(
                &schema.criteria,
                values,
                &request.criteria_sections,
                "criteria",
                &mut issues,
            );
            let emitted = emit_fields(&fields, values, encoding, true, &mut issues);
            with_sections(&request.criteria_sections, emitted)
        }
        (CriteriaInput::Raw(value), Some(Encoding::Raw)) => {
            if let Some(field) = schema.criteria.first() {
                let values = BTreeMap::from([(field.name.clone(), Value::Single(value.clone()))]);
                emit_fields(&schema.criteria, &values, Encoding::Raw, true, &mut issues)
            } else if value == NULL_CRITERION {
                String::new()
            } else if value.is_empty() {
                issues.push(diagnostic(
                    "criteria",
                    "invalid_value",
                    "empty criteria is not allowed; omit criteria or pass NULL",
                    Severity::Error,
                ));
                String::new()
            } else {
                issues.push(diagnostic(
                    "criteria",
                    "unknown_criteria",
                    "no raw criterion is linked to this function",
                    Severity::Error,
                ));
                String::new()
            }
        }
        (CriteriaInput::Raw(_), Some(Encoding::Named)) => {
            issues.push(diagnostic(
                "criteria",
                "invalid_shape",
                "this profile requires a named criteria map",
                Severity::Error,
            ));
            String::new()
        }
        _ => String::new(),
    };
    if issues
        .iter()
        .any(|issue| issue.severity != Severity::Warning)
    {
        return Err(Error::Validation(issues));
    }
    let mut segments = vec![
        request.device.clone(),
        schema.function.name.clone(),
        parameters,
        if criteria.is_empty() {
            NULL_CRITERION.into()
        } else {
            criteria
        },
        request.timeout.to_string(),
    ];
    segments.push(request.pass_path.clone().unwrap_or_default());
    segments.push(request.fail_path.clone().unwrap_or_default());
    if let Some(error_code) = &request.error_code {
        segments.push(error_code.clone());
    }
    Ok(ComposeResult {
        line: segments.join("|"),
        warnings: issues,
    })
}

pub(crate) fn emit_fields(
    fields: &[Field],
    values: &BTreeMap<String, Value>,
    encoding: Encoding,
    criteria: bool,
    issues: &mut Vec<Diagnostic>,
) -> String {
    emit_fields_with_syntax(fields, values, encoding, criteria, issues, None)
}

fn emit_fields_with_syntax(
    fields: &[Field],
    values: &BTreeMap<String, Value>,
    encoding: Encoding,
    criteria: bool,
    issues: &mut Vec<Diagnostic>,
    syntax: Option<&FieldSyntaxes>,
) -> String {
    let prefix = if criteria { "criteria" } else { "params" };
    let raw_criteria = criteria && encoding == Encoding::Raw;
    let mut parts = Vec::new();
    for field in fields {
        let key = format!("{prefix}.{}", field.name);
        let value = values
            .get(&field.name)
            .filter(|value| !raw_criteria || !is_null_criterion(field, value));
        let Some(value) = value else {
            if field.required {
                issues.push(diagnostic(
                    &key,
                    "required",
                    "required value is missing",
                    Severity::Error,
                ));
            }
            continue;
        };
        let local = FieldSyntax::default();
        let syntax = syntax
            .and_then(|syntax| syntax.get(&field.name))
            .unwrap_or(&local);
        let raw = validate_value(field, value, encoding, &key, issues, syntax);
        parts.push(if encoding == Encoding::Named {
            format!("{}={raw}", field.name)
        } else {
            raw
        });
    }
    for (name, value) in values
        .iter()
        .filter(|(name, _)| !fields.iter().any(|field| field.name == **name))
    {
        let key = format!("{prefix}.{name}");
        if criteria && encoding == Encoding::Named {
            issues.push(diagnostic(
                &key,
                "unknown_criteria_key",
                "unknown criteria key preserved without semantic validation",
                Severity::Warning,
            ));
            if name.trim().is_empty()
                || name.trim() != name
                || name.contains(['|', '\r', '\n', '&', '='])
            {
                issues.push(diagnostic(
                    &key,
                    "invalid_key",
                    "invalid criteria key",
                    Severity::Error,
                ));
            }
            let raw = match value {
                Value::Single(raw) => raw.clone(),
                Value::Multiple(values) => values.join(","),
            };
            if raw.trim().is_empty() || raw.contains(['|', '\r', '\n', '&', '=']) {
                issues.push(diagnostic(
                    &key,
                    "invalid_value",
                    "unknown criterion must still be a nonempty valid assignment value",
                    Severity::Error,
                ));
            } else {
                check_unknown_criterion_references(value, &raw, &key, issues);
            }
            parts.push(format!("{name}={raw}"));
        } else {
            issues.push(diagnostic(
                &key,
                "unknown_parameter",
                "unknown input key",
                Severity::Error,
            ));
        }
    }
    parts.join(if encoding == Encoding::Named { "&" } else { "" })
}

fn is_null_criterion(field: &Field, value: &Value) -> bool {
    match value {
        Value::Single(raw) => raw == NULL_CRITERION,
        Value::Multiple(values) => {
            matches!(values.as_slice(), [raw] if raw == NULL_CRITERION)
                && field.definition.as_ref().is_some_and(|definition| {
                    definition.cardinality == "MULTIPLE" || definition.kind == "list[int]"
                })
        }
    }
}

fn section_fields(
    fields: &[Field],
    values: &BTreeMap<String, Value>,
    sections: &[String],
    prefix: &str,
    issues: &mut Vec<Diagnostic>,
) -> Vec<Field> {
    let mut fields = fields.to_vec();
    if sections.is_empty() {
        return fields;
    }
    for field in &mut fields {
        if field.required && !values.contains_key(&field.name) {
            issues.push(diagnostic(
                &format!("{prefix}.{}", field.name),
                "required_from_section",
                "required value is not given inline; it is assumed to come from a referenced section",
                Severity::Warning,
            ));
        }
        field.required = false;
    }
    fields
}

fn with_sections(sections: &[String], emitted: String) -> String {
    sections
        .iter()
        .cloned()
        .chain((!emitted.is_empty()).then_some(emitted))
        .collect::<Vec<_>>()
        .join("&")
}

const REFERENCE_SENTINEL: char = '\u{E000}';

struct Reference {
    start: usize,
    end: usize,
    kind: u8,
}

fn reference_opener(bytes: &[u8], index: usize) -> bool {
    bytes.get(index) == Some(&b'*')
        && bytes.get(index + 1).is_some_and(u8::is_ascii_uppercase)
        && bytes.get(index + 2) == Some(&b':')
}

fn check_unknown_criterion_references(
    value: &Value,
    raw: &str,
    key: &str,
    issues: &mut Vec<Diagnostic>,
) {
    if let Value::Multiple(items) = value {
        for item in items {
            let mut item_issues = Vec::new();
            let _ = check_value_references(item, key, &mut item_issues);
            if let Some(error) = item_issues
                .into_iter()
                .find(|issue| issue.severity == Severity::Error)
            {
                issues.push(error);
                return;
            }
        }
    }
    for item in unknown_criterion_values(raw) {
        let _ = check_value_references(item, key, issues);
    }
}

fn unknown_criterion_values(raw: &str) -> impl Iterator<Item = &str> {
    let mut separators = Vec::new();
    if raw.contains(',') {
        let bytes = raw.as_bytes();
        let mut open_references = Vec::new();
        for (index, byte) in bytes.iter().enumerate() {
            match byte {
                b',' => separators.push(index),
                b'*' if reference_opener(bytes, index) => open_references.push(separators.len()),
                b'#' => {
                    if let Some(count) = open_references.pop() {
                        separators.truncate(count);
                    }
                }
                _ => {}
            }
        }
    }
    let mut start = 0;
    separators
        .into_iter()
        .chain(std::iter::once(raw.len()))
        .map(move |end| {
            let value = &raw[start..end];
            start = end + 1;
            value
        })
}

/// Finds `*X:payload#` tokens; nested openers raise the depth so the matching `#` ends the token.
fn references(raw: &str) -> std::result::Result<Vec<Reference>, ()> {
    let bytes = raw.as_bytes();
    let mut found = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if !reference_opener(bytes, index) {
            index += 1;
            continue;
        }
        let start = index;
        let mut depth = 1;
        index += 3;
        let end = loop {
            match bytes.get(index) {
                None => return Err(()),
                Some(b'#') => {
                    depth -= 1;
                    if depth == 0 {
                        break index;
                    }
                    index += 1;
                }
                Some(_) if reference_opener(bytes, index) => {
                    if !matches!(bytes.get(index + 1), Some(b'V' | b'E' | b'I' | b'T')) {
                        return Err(());
                    }
                    depth += 1;
                    index += 3;
                }
                Some(_) => index += 1,
            }
        };
        if raw
            .get(start + 3..end)
            .is_none_or(|payload| payload.trim().is_empty())
        {
            return Err(());
        }
        found.push(Reference {
            start,
            end: end + 1,
            kind: bytes.get(start + 1).copied().unwrap_or_default(),
        });
        index = end + 1;
    }
    Ok(found)
}

fn without_references(raw: &str, replacement: &str) -> Option<String> {
    let mut output = String::new();
    let mut cursor = 0;
    for reference in references(raw).ok()? {
        output.push_str(raw.get(cursor..reference.start)?);
        output.push_str(replacement);
        cursor = reference.end;
    }
    output.push_str(raw.get(cursor..)?);
    Some(output)
}

fn check_value_references(
    raw: &str,
    key: &str,
    issues: &mut Vec<Diagnostic>,
) -> Option<Vec<Reference>> {
    if raw.starts_with('*')
        && ["*E:", "*I:", "*T:"].iter().any(|prefix| {
            raw.strip_prefix(prefix)
                .is_some_and(|tail| !tail.trim().is_empty())
        })
    {
        issues.push(diagnostic(
            key,
            "runtime_reference_unchecked",
            "engine reference preserved; runtime target and value are unchecked",
            Severity::Warning,
        ));
        return None;
    }
    let found = match references(raw) {
        Ok(found)
            if (!found.is_empty() || !raw.starts_with('*'))
                && found
                    .iter()
                    .all(|reference| matches!(reference.kind, b'V' | b'E' | b'I' | b'T')) =>
        {
            found
        }
        _ => {
            issues.push(diagnostic(
                key,
                "invalid_reference",
                "expected *V:, *E:, *I:, or *T: references with a nonempty payload ending in #",
                Severity::Error,
            ));
            return None;
        }
    };
    if !found.is_empty() {
        let runtime = found.iter().any(|reference| reference.kind != b'V');
        issues.push(diagnostic(
            key,
            if runtime {
                "runtime_reference_unchecked"
            } else {
                "bundle_reference_unchecked"
            },
            "reference preserved; its target and value are unchecked outside a bundle",
            Severity::Warning,
        ));
    }
    Some(found)
}

pub(crate) fn validate_references(raw: &str, key: &str, issues: &mut Vec<Diagnostic>) -> bool {
    check_value_references(raw, key, issues).is_some()
}

/// True for one `*V:Header#` token naming a whole data section (no top-level `-key`).
pub(crate) fn is_section_reference(raw: &str) -> bool {
    if raw.contains(['|', '&', '=', '"']) || raw.chars().any(char::is_control) {
        return false;
    }
    let Ok(found) = references(raw) else {
        return false;
    };
    matches!(found.as_slice(), [reference]
        if reference.start == 0 && reference.end == raw.len() && reference.kind == b'V')
        && raw
            .get(3..raw.len() - 1)
            .and_then(|payload| without_references(payload, ""))
            .is_some_and(|header| !header.contains('-'))
}

/// Separates standalone whole-section entries from `key=value` assignments in a named payload.
pub(crate) fn split_section_references(raw: &str) -> (String, Vec<String>) {
    let (sections, assignments): (Vec<_>, Vec<_>) = raw
        .split('&')
        .partition(|entry| is_section_reference(entry));
    (
        assignments.join("&"),
        sections.into_iter().map(str::to_string).collect(),
    )
}

#[derive(Default)]
pub(crate) struct LineSyntaxCache {
    patterns: HashMap<(String, bool), Option<String>>,
    constraints: HashMap<String, Option<String>>,
}

impl LineSyntaxCache {
    pub(crate) fn support_issues(&mut self, schema: &FunctionSchema) -> Vec<Diagnostic> {
        support_issues_for(schema, SupportMode::Listing(self))
    }

    fn errors(&mut self, definition: &Definition) -> (Option<&String>, Option<&String>) {
        // Listings only need compile verdicts, not the compiled matchers.
        let pattern = self
            .patterns
            .entry((definition.value_pattern.clone(), is_multiple(definition)))
            .or_insert_with_key(|(template, multiple)| compile_pattern(template, *multiple).err());
        let constraint = self
            .constraints
            .entry(definition.allowed_values.clone())
            .or_insert_with_key(|constraint| allowed(constraint).err());
        (pattern.as_ref(), constraint.as_ref())
    }
}

#[derive(Default)]
struct FieldSyntax {
    pattern: OnceCell<std::result::Result<Regex, String>>,
    allowed: OnceCell<std::result::Result<Allowed, String>>,
}

impl FieldSyntax {
    fn errors(&self, definition: &Definition) -> (Option<&String>, Option<&String>) {
        (
            self.pattern(definition).as_ref().err(),
            self.allowed(definition).as_ref().err(),
        )
    }

    fn pattern(&self, definition: &Definition) -> &std::result::Result<Regex, String> {
        self.pattern.get_or_init(|| pattern(definition))
    }

    fn allowed(&self, definition: &Definition) -> &std::result::Result<Allowed, String> {
        self.allowed
            .get_or_init(|| allowed(&definition.allowed_values))
    }
}

fn validate_value(
    field: &Field,
    value: &Value,
    encoding: Encoding,
    key: &str,
    issues: &mut Vec<Diagnostic>,
    syntax: &FieldSyntax,
) -> String {
    let values = match value {
        Value::Single(raw) => vec![raw.as_str()],
        Value::Multiple(values) => values.iter().map(String::as_str).collect(),
    };
    let Some(definition) = &field.definition else {
        return values.join(",");
    };
    let multi = is_multiple(definition);
    if multi != matches!(value, Value::Multiple(_)) || values.is_empty() {
        issues.push(diagnostic(
            key,
            "cardinality",
            "SINGLE needs a string; MULTIPLE needs a nonempty string array",
            Severity::Error,
        ));
    }
    for raw in &values {
        if raw.trim().is_empty()
            || raw.contains(['|', '\r', '\n'])
            || (encoding == Encoding::Named && raw.contains(['&', '=']))
            || (multi && raw.contains(','))
        {
            issues.push(diagnostic(
                key,
                "invalid_value",
                "empty values or reserved delimiters are not allowed",
                Severity::Error,
            ));
            continue;
        }
        let Some(found) = check_value_references(raw, key, issues) else {
            continue;
        };
        if matches!(found.as_slice(), [reference] if reference.start == 0 && reference.end == raw.len())
        {
            continue;
        }
        let Ok(expression) = syntax.pattern(definition) else {
            continue;
        };
        let checked = if found.is_empty() {
            raw.to_string()
        } else {
            without_references(raw, &REFERENCE_SENTINEL.to_string()).unwrap_or_default()
        };
        let Some(captures) = expression.captures(&checked) else {
            let issue = if found.is_empty() {
                diagnostic(
                    key,
                    "pattern_violation",
                    format!("value does not match {}", definition.value_pattern),
                    Severity::Error,
                )
            } else {
                diagnostic(
                    key,
                    "reference_pattern_unchecked",
                    format!(
                        "literal text around references does not match {}; the referenced value may supply the rest",
                        definition.value_pattern
                    ),
                    Severity::Incomplete,
                )
            };
            issues.push(
                issue
                    .expected(definition.value_pattern.clone())
                    .actual(*raw),
            );
            continue;
        };
        let captured: Vec<_> = captures
            .iter()
            .skip(1)
            .flatten()
            .map(|capture| capture.as_str())
            .collect();
        let tokens = if captured.is_empty() {
            vec![checked.as_str()]
        } else {
            captured
        };
        for token in tokens {
            if token.contains(REFERENCE_SENTINEL) {
                continue;
            }
            let numeric = if definition.unit.is_empty() {
                token
            } else {
                token.strip_suffix(&definition.unit).unwrap_or(token)
            };
            let valid_type = match definition.kind.as_str() {
                "int" | "list[int]" => canonical_number(numeric) && numeric.parse::<i64>().is_ok(),
                "double" => {
                    canonical_number(numeric) && numeric.parse::<f64>().is_ok_and(f64::is_finite)
                }
                "string" => true,
                _ => false,
            };
            if !valid_type {
                issues.push(diagnostic(
                    key,
                    "type_violation",
                    format!("expected {} with unit {}", definition.kind, definition.unit),
                    Severity::Error,
                ));
                continue;
            }
            match syntax.allowed(definition) {
                Ok(Allowed::Characters(expression)) if !expression.is_match(token) => {
                    issues.push(diagnostic(
                        key,
                        "allowed_values",
                        "value contains characters outside the allowed class",
                        Severity::Error,
                    ));
                }
                Ok(Allowed::Set(values))
                    if !values
                        .iter()
                        .any(|value| value == token || value == numeric) =>
                {
                    issues.push(diagnostic(
                        key,
                        "allowed_values",
                        "value is not in the allowed set",
                        Severity::Error,
                    ));
                }
                Ok(Allowed::Range(lower, upper))
                    if !numeric.parse::<f64>().is_ok_and(|number| {
                        number.is_finite() && number >= *lower && number <= *upper
                    }) =>
                {
                    issues.push(diagnostic(
                        key,
                        "allowed_values",
                        "value is outside the allowed numeric range",
                        Severity::Error,
                    ));
                }
                _ => {}
            }
        }
    }
    values.join(",")
}

fn canonical_number(token: &str) -> bool {
    fn digits(part: &str) -> bool {
        !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
    }
    let unsigned = token.strip_prefix('-').unwrap_or(token);
    let (integer, fraction) = unsigned
        .split_once('.')
        .map_or((unsigned, None), |(integer, fraction)| {
            (integer, Some(fraction))
        });
    digits(integer) && (integer == "0" || !integer.starts_with('0')) && fraction.is_none_or(digits)
}

fn is_multiple(definition: &Definition) -> bool {
    definition.cardinality == "MULTIPLE" || definition.kind == "list[int]"
}

fn pattern(definition: &Definition) -> std::result::Result<Regex, String> {
    compile_pattern(&definition.value_pattern, is_multiple(definition))
}

fn compile_pattern(template: &str, multi: bool) -> std::result::Result<Regex, String> {
    let original = template.trim();
    if original.is_empty() {
        return Err("value_pattern is missing".into());
    }
    let alternatives = original
        .lines()
        .map(|template| pattern_expression(template.trim(), multi))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Regex::new(&format!("\\A(?:{})\\z", alternatives.join("|"))).map_err(|error| error.to_string())
}

fn pattern_expression(original: &str, multi: bool) -> std::result::Result<String, String> {
    static REPETITION: LazyLock<std::result::Result<Regex, regex::Error>> =
        LazyLock::new(|| Regex::new(r"^<[^<>]+>(?:,\s*<[^<>]+>)+,?\s*(?:\.{3}|\u{2026})$"));
    if original.is_empty() {
        return Err("pattern alternatives must be nonempty".into());
    }
    let repetition = REPETITION.as_ref().map_err(ToString::to_string)?;
    let source = if repetition.is_match(original) {
        if !multi {
            return Err("a repeated template requires MULTIPLE cardinality".into());
        }
        "<value>"
    } else {
        original
    };
    if source.contains(['[', ']', '{', '}', '\u{2026}']) || source.contains("...") {
        return Err("optional or undocumented repetition syntax is unsupported".into());
    }
    let mut expression = String::new();
    let mut remaining = source;
    let mut count = 0;
    while let Some(start) = remaining.find('<') {
        expression.push_str(&regex::escape(&remaining[..start]));
        let tail = &remaining[start + 1..];
        let end = tail.find('>').ok_or("unterminated pattern placeholder")?;
        let name = &tail[..end];
        if name.is_empty()
            || !name
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '_')
        {
            return Err("placeholder names must contain letters, digits, or underscores".into());
        }
        expression.push_str("(.+?)");
        count += 1;
        remaining = &tail[end + 1..];
    }
    if remaining.contains('>') || (multi && count != 1) {
        return Err("MULTIPLE requires a scalar or uniform repeated placeholder template".into());
    }
    expression.push_str(&regex::escape(remaining));
    Ok(expression)
}

enum Allowed {
    Any,
    Set(Vec<String>),
    Range(f64, f64),
    Characters(Regex),
}

fn allowed(raw: &str) -> std::result::Result<Allowed, String> {
    static CHARACTER_CLASS: LazyLock<std::result::Result<Regex, regex::Error>> =
        LazyLock::new(|| Regex::new(r"^\[(?:[A-Za-z0-9](?:-[A-Za-z0-9])?)+\]$"));
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(Allowed::Any);
    }
    if let Some(inner) = raw
        .strip_prefix('{')
        .and_then(|value| value.strip_suffix('}'))
    {
        let values: Vec<_> = inner
            .split(',')
            .map(|value| value.trim().to_string())
            .collect();
        if values.iter().any(String::is_empty) {
            return Err("allowed-value set contains an empty member".into());
        }
        return Ok(Allowed::Set(values));
    }
    if let Some(inner) = raw
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        && let Some((lower, upper)) = inner.split_once("..")
    {
        let lower = lower
            .trim()
            .parse::<f64>()
            .map_err(|_| "invalid lower bound")?;
        let upper = upper
            .trim()
            .parse::<f64>()
            .map_err(|_| "invalid upper bound")?;
        if lower.is_finite() && upper.is_finite() && lower <= upper {
            return Ok(Allowed::Range(lower, upper));
        }
    }
    let character_class = CHARACTER_CLASS.as_ref().map_err(ToString::to_string)?;
    if character_class.is_match(raw) {
        return Regex::new(&format!("\\A{raw}+\\z"))
            .map(Allowed::Characters)
            .map_err(|error| error.to_string());
    }
    Err("only explicit {sets}, [lower..upper] numeric ranges, and ASCII character classes are supported".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_catalog_syntax_extensions_do_not_hide_unsupported_constraints() {
        for template in [
            "MCS<index>\n[OFDM<index>]",
            "MCS<index>\n\nOFDM<index>",
            "MCS<index>\nOFDM<",
        ] {
            let definition = Definition {
                cardinality: "SINGLE".into(),
                value_pattern: template.into(),
                ..Definition::default()
            };
            assert!(pattern(&definition).is_err(), "accepted {template:?}");
        }
        for constraint in ["[Z-A]", "[^A-Z]", "[A-Z]*", "[A-Z]|.*", "unreviewed prose"] {
            assert!(allowed(constraint).is_err(), "accepted {constraint:?}");
        }
    }

    #[test]
    fn live_catalog_rate_patterns_accept_alternatives() -> std::result::Result<(), String> {
        for separator in ["\n", "\r\n"] {
            let definition = Definition {
                name: "DATA_RATE".into(),
                kind: "string".into(),
                cardinality: "SINGLE".into(),
                value_pattern: ["MCS<index>", "OFDM<index>", "CCK<index>"].join(separator),
                allowed_values: "[0..99]".into(),
                ..Definition::default()
            };
            let expression = pattern(&definition)?;
            for (raw, expected) in [("MCS0", "0"), ("OFDM6", "6"), ("CCK11", "11")] {
                let captures = expression
                    .captures(raw)
                    .ok_or_else(|| format!("live catalog pattern rejected {raw}"))?;
                let values: Vec<_> = captures.iter().skip(1).flatten().collect();
                assert_eq!(values.len(), 1);
                assert_eq!(values[0].as_str(), expected);
            }
            for raw in ["OFDM6\nCCK11", "UNKNOWN6", "OFDM", "prefixOFDM6"] {
                assert!(!expression.is_match(raw), "accepted {raw:?}");
            }
        }
        Ok(())
    }

    #[test]
    fn numeric_tokens_require_canonical_forms() {
        for (kind, unit, tokens, valid) in [
            ("int", "dB", vec!["+5dB", "007dB", "5.0dB"], false),
            ("int", "dB", vec!["5dB", "-3dB", "0dB"], true),
            (
                "double",
                "",
                vec!["+2.5", "007", "5.", ".5", "5e0", "1e-3"],
                false,
            ),
            ("double", "", vec!["5", "5.0", "-2.25", "0.5"], true),
        ] {
            let field = Field {
                name: "POWER".into(),
                device_name: "WIFI_TEST".into(),
                position: Some(1),
                required: true,
                definition: Some(Definition {
                    kind: kind.into(),
                    cardinality: "SINGLE".into(),
                    value_pattern: "<power>".into(),
                    unit: unit.into(),
                    ..Definition::default()
                }),
            };
            for token in tokens {
                let mut issues = vec![];
                validate_value(
                    &field,
                    &Value::Single(token.into()),
                    Encoding::Named,
                    "params.POWER",
                    &mut issues,
                    &FieldSyntax::default(),
                );
                assert_eq!(
                    issues.iter().any(|issue| issue.code == "type_violation"),
                    !valid,
                    "{kind} {token}: {issues:?}"
                );
            }
        }
    }

    #[test]
    fn live_catalog_repeated_patterns_allow_comma_before_ellipsis()
    -> std::result::Result<(), String> {
        for template in [
            "<ant1>,<ant2>,\u{2026}",
            "<ant1>,<ant2>,...",
            "<ant1>,<ant2>...",
        ] {
            let definition = Definition {
                kind: "int".into(),
                cardinality: "MULTIPLE".into(),
                value_pattern: template.into(),
                ..Definition::default()
            };
            let expression = pattern(&definition)?;
            assert!(expression.is_match("1"));
            let field = Field {
                name: "ANT".into(),
                device_name: "WIFI_TEST".into(),
                position: Some(1),
                required: true,
                definition: Some(definition),
            };
            let mut issues = vec![];
            validate_value(
                &field,
                &Value::Multiple(vec!["1,2".into()]),
                Encoding::Named,
                "params.ANT",
                &mut issues,
                &FieldSyntax::default(),
            );
            assert!(issues.iter().any(|issue| issue.code == "invalid_value"));
        }
        Ok(())
    }

    #[test]
    fn live_catalog_standard_character_constraints_are_checked() {
        let field = Field {
            name: "STANDARD".into(),
            device_name: "WIFI_TEST".into(),
            position: Some(1),
            required: true,
            definition: Some(Definition {
                kind: "string".into(),
                cardinality: "SINGLE".into(),
                value_pattern: "11<generation>".into(),
                allowed_values: "[A-Z0-9]".into(),
                ..Definition::default()
            }),
        };
        let schema = FunctionSchema {
            function: Function {
                source: "DLL".into(),
                interface: "WIFI_TEST".into(),
                name: "TX_MULTI_VERIFICATION".into(),
                convention: Some(2),
                ..Function::default()
            },
            device_scope: "WIFI_TEST".into(),
            parameters: vec![field.clone()],
            criteria: vec![],
            examples: vec![],
            diagnostics: vec![],
        };
        assert!(BundleGrammar::new(&schema).support_issues.is_empty());
        for (raw, valid) in [
            ("11AG", true),
            ("11AX", true),
            ("11BE", true),
            ("11ag", false),
            ("11A!", false),
        ] {
            let mut issues = vec![];
            validate_value(
                &field,
                &Value::Single(raw.into()),
                Encoding::Named,
                "params.STANDARD",
                &mut issues,
                &FieldSyntax::default(),
            );
            assert_eq!(issues.is_empty(), valid, "{raw}: {issues:?}");
        }
    }

    fn audited(encoding: &str, scope: &str, keys: &[(bool, &str, &str)]) -> AuditedGrammar {
        AuditedGrammar {
            encoding: encoding.into(),
            scope: scope.into(),
            script_keys: keys
                .iter()
                .map(|(criterion, name, scope)| crate::model::ScriptKeyAudit {
                    criterion: *criterion,
                    name: (*name).into(),
                    scope: (*scope).into(),
                })
                .collect(),
        }
    }

    fn named_schema(name: &str, grammar: Option<AuditedGrammar>, keys: &[&str]) -> FunctionSchema {
        FunctionSchema {
            function: Function {
                source: "DLL".into(),
                interface: "WIFI_TEST".into(),
                name: name.into(),
                convention: Some(2),
                audited_grammar: grammar,
                ..Function::default()
            },
            device_scope: "WIFI_TEST".into(),
            parameters: keys
                .iter()
                .map(|key| Field {
                    name: (*key).into(),
                    device_name: "WIFI_TEST".into(),
                    position: Some(1),
                    required: true,
                    definition: Some(Definition {
                        kind: "string".into(),
                        cardinality: "SINGLE".into(),
                        value_pattern: "<v>".into(),
                        ..Definition::default()
                    }),
                })
                .collect(),
            criteria: vec![],
            examples: vec![],
            diagnostics: vec![],
        }
    }

    #[test]
    fn audited_grammar_replaces_built_in_profiles() {
        let mut function = named_schema("NEW_DLL_FN", None, &[]).function;
        assert_eq!(profile(&function), None);
        function.audited_grammar = Some(audited("named", "line", &[]));
        assert_eq!(profile(&function), Some(Encoding::Named));
        assert_eq!(bundle_profile(&function), Some(Encoding::Named));
        function.audited_grammar = Some(audited("named", "bundle", &[]));
        assert_eq!(profile(&function), None);
        assert_eq!(bundle_profile(&function), Some(Encoding::Named));
        function.audited_grammar = Some(audited("raw", "line", &[]));
        assert_eq!(profile(&function), None, "raw requires convention 1");

        let mut tx = named_schema("TX_MULTI_VERIFICATION", None, &[]).function;
        assert_eq!(profile(&tx), Some(Encoding::Named));
        tx.audited_grammar = Some(AuditedGrammar::default());
        assert_eq!(
            profile(&tx),
            None,
            "unaudited catalog row overrides built-in"
        );
        assert_eq!(bundle_profile(&tx), None);
    }

    #[test]
    fn audited_script_keys_replace_built_in_allowlists() {
        let grammar = audited(
            "named",
            "line",
            &[(false, "CUSTOM", "line"), (false, "SWEEP", "bundle")],
        );
        let schema = named_schema("NEW_DLL_FN", Some(grammar), &["CUSTOM", "SWEEP"]);
        let line: Vec<_> = support_issues(&schema)
            .into_iter()
            .map(|issue| issue.field)
            .collect();
        assert_eq!(line, vec!["params.SWEEP".to_string()]);
        assert!(BundleGrammar::new(&schema).support_issues.is_empty());

        let schema = named_schema(
            "TX_MULTI_VERIFICATION",
            Some(audited("named", "line", &[])),
            &["ANT"],
        );
        assert_eq!(
            support_issues(&schema)
                .into_iter()
                .map(|issue| issue.field)
                .collect::<Vec<_>>(),
            vec!["params.ANT".to_string()],
            "built-in ANT allowlist must not apply once the catalog audits keys"
        );
    }
}
