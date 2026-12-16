use std::collections::{BTreeMap, HashMap, HashSet, hash_map::Entry};

use crate::{
    Engine, Error, device_target, function_lookup_key, grammar,
    model::{Diagnostic, Field, Severity},
};

use super::{BundleDiagnostic, ExecutionRow, semantics::has_reference};

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Variant {
    Default,
    IplasProject,
    IplasOffline,
    UncheckedIplas,
    OspProxy,
}

impl Variant {
    fn for_row(source: &str, interface: &str, mode: Option<&str>, row: &ExecutionRow) -> Self {
        if source == "DLL"
            && interface.eq_ignore_ascii_case("OSP")
            && row.function.eq_ignore_ascii_case("VERIFICATION_TX_POWER")
            && mode == Some("PROXY")
        {
            return Self::OspProxy;
        }
        if source != "BUILT-IN"
            || !interface.eq_ignore_ascii_case("IPLAS")
            || !row.function.eq_ignore_ascii_case("WRITE_DATA")
        {
            return Self::Default;
        }
        match (
            row.parameters.as_str(),
            row.criteria.as_str(),
            row.timeout.as_str(),
        ) {
            ("Type", "Offline", timeout) if timeout.parse::<u64>().is_ok_and(|value| value > 0) => {
                Self::IplasOffline
            }
            (params, "NULL", "NULL")
                if params.split('&').any(|entry| {
                    entry
                        .split_once('=')
                        .is_some_and(|(key, _)| matches!(key, "Project" | "TSP"))
                }) =>
            {
                Self::IplasProject
            }
            _ => Self::UncheckedIplas,
        }
    }
}

pub(super) fn validate(
    engine: &Engine,
    execution: &[ExecutionRow],
    scope: Option<&str>,
    diagnostics: &mut Vec<BundleDiagnostic>,
) {
    let mut schemas = HashMap::new();
    for row in execution {
        if row.device.eq_ignore_ascii_case("MACRO") {
            continue;
        }
        let mut issues = Vec::new();
        let (device, mode) = if row
            .device
            .get(..3)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("dll"))
            && let Some((device, mode)) = row.device.split_once('#')
        {
            if !matches!(mode, "QUICK" | "PROXY") {
                issues.push(grammar::diagnostic("device", "CATALOG_DISPATCH_UNCHECKED", "Function identity is resolved separately; the supplied dispatch mode remains unaudited.", Severity::Incomplete));
            }
            (device, Some(mode))
        } else {
            (row.device.as_str(), None)
        };
        if has_reference(device) || has_reference(&row.function) {
            diagnostics.push(
                BundleDiagnostic::new(
                    "catalog",
                    "CATALOG_IDENTITY_UNCHECKED",
                    "Runtime-dependent Function identity cannot be resolved against the catalog.",
                )
                .at(&row.file, row.line, Some(&row.section), Some(&row.row))
                .field("function", None)
                .unchecked(),
            );
            continue;
        }
        let mut variant = Variant::Default;
        let resolved = match device_target(device) {
            Ok((source, interface)) => {
                variant = Variant::for_row(source, interface, mode, row);
                let key = (
                    function_lookup_key(source, interface, &row.function),
                    variant,
                );
                match schemas.entry(key) {
                    Entry::Occupied(cached) => Ok(cached.into_mut()),
                    Entry::Vacant(slot) => {
                        engine
                            .resolve_function(device, &row.function)
                            .map(|function| {
                                let payloads = match variant {
                                    Variant::Default => {
                                        grammar::bundle_validation_payloads(function)
                                    }
                                    Variant::IplasProject => {
                                        Some(grammar::BundlePayloads::iplas_project())
                                    }
                                    Variant::IplasOffline | Variant::UncheckedIplas => None,
                                    Variant::OspProxy => Some(grammar::BundlePayloads::osp_proxy()),
                                };
                                slot.insert(
                                    engine
                                        .linked_schema(function, scope)
                                        .map(|schema| {
                                            let grammar = grammar::BundleGrammar::with_payloads(
                                                &schema, payloads,
                                            );
                                            (schema, grammar)
                                        })
                                        .map_err(|error| (payloads, error)),
                                )
                            })
                    }
                }
            }
            Err(error) => Err(error),
        };
        let prepared = match &resolved {
            Ok(entry) => entry
                .as_ref()
                .map_err(|(encoding, error)| (*encoding, error)),
            Err(error) => Err((None, error)),
        };
        match prepared {
            Ok(_) if variant == Variant::IplasOffline => {}
            Ok(_) if variant == Variant::UncheckedIplas => {
                issues.push(grammar::diagnostic(
                    "function",
                    "CATALOG_VARIANT_UNCHECKED",
                    "No audited IPLAS WRITE_DATA bundle variant matches the PARAM, CRITERIA, and TIMEOUT fields.",
                    Severity::Incomplete,
                ));
            }
            Ok((schema, grammar)) => {
                issues.extend(grammar.payload_support_issues(
                    schema,
                    &row.parameters,
                    &row.criteria,
                ));
                for (raw, fields, criteria) in [
                    (row.parameters.as_str(), schema.parameters.as_slice(), false),
                    (row.criteria.as_str(), schema.criteria.as_slice(), true),
                ] {
                    let (trace_field, diagnostic_field) = if criteria {
                        ("criteria", "criteria")
                    } else {
                        ("parameters", "params")
                    };
                    if !grammar.allows_section_expansion(criteria)
                        && row
                            .field_traces
                            .iter()
                            .any(|trace| trace.field == trace_field && trace.whole_section)
                    {
                        issues.push(grammar::diagnostic(
                            diagnostic_field,
                            "CATALOG_SECTION_EXPANSION_UNCHECKED",
                            "This field profile does not audit whole-section substitutions.",
                            Severity::Incomplete,
                        ));
                        continue;
                    }
                    if variant == Variant::IplasProject && criteria {
                        continue;
                    }
                    validate_payload(raw, fields, grammar, criteria, &mut issues);
                }
            }
            Err((payloads, error)) => {
                if let Some(payloads) = payloads {
                    for (raw, criteria) in [(&row.parameters, false), (&row.criteria, true)] {
                        if payloads.encoding(criteria) != Some(grammar::Encoding::Named) {
                            continue;
                        }
                        for assignment in raw.split('&') {
                            validate_unresolved_assignment(assignment, criteria, &mut issues);
                        }
                        let assignments = raw
                            .split('&')
                            .filter(|assignment| {
                                !has_reference(
                                    assignment
                                        .split_once('=')
                                        .map_or(*assignment, |(name, _)| name),
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("&");
                        if !assignments.is_empty() && assignments != "NULL" {
                            grammar::parse_fields(
                                &assignments,
                                &[],
                                grammar::Encoding::Named,
                                criteria,
                                &mut issues,
                            );
                        }
                    }
                }
                let field = match error {
                    Error::InvalidInput { field, .. } => field.as_str(),
                    _ => "function",
                };
                issues.push(grammar::diagnostic(
                    field,
                    error.code(),
                    error.to_string(),
                    if matches!(error, Error::Knowledge(_) | Error::UnsupportedGrammar(_)) {
                        Severity::Incomplete
                    } else {
                        Severity::Error
                    },
                ));
            }
        }
        for Diagnostic {
            field,
            code,
            message,
            severity,
            ..
        } in issues
        {
            let evidence = format!(
                "execution={}; call_site={}",
                row.id,
                row.call_site.as_deref().unwrap_or("none")
            );
            let mut issue = BundleDiagnostic::new("catalog", &code, &message)
                .at(&row.file, row.line, Some(&row.section), Some(&row.row))
                .field(&field, Some(&evidence));
            issue.severity = match severity {
                Severity::Error => "error",
                Severity::Warning if code != "unknown_criteria_key" => "warning",
                Severity::Warning | Severity::Incomplete => "unsupported",
            };
            diagnostics.push(issue);
        }
    }
}

fn validate_payload(
    raw: &str,
    fields: &[Field],
    grammar: &grammar::BundleGrammar,
    criteria: bool,
    issues: &mut Vec<Diagnostic>,
) {
    let prefix = if criteria { "criteria" } else { "params" };
    let raw = if raw == "NULL" { "" } else { raw };
    let Some(encoding) = grammar.field_encoding(criteria) else {
        if raw.is_empty() {
            for field in fields.iter().filter(|field| field.required) {
                issues.push(grammar::diagnostic(
                    &format!("{prefix}.{}", field.name),
                    "required",
                    "required value is missing",
                    Severity::Error,
                ));
            }
        }
        return;
    };
    if has_reference(raw) {
        issues.push(grammar::diagnostic(
            prefix,
            "CATALOG_VALUE_UNCHECKED",
            "Unresolved bundle or runtime values cannot establish catalog compatibility.",
            Severity::Incomplete,
        ));
        if encoding == grammar::Encoding::Raw {
            return;
        }
    }
    let mut check_fields = fields.to_vec();
    let mut literal_assignments = Vec::new();
    let mut seen = HashSet::new();
    let mut dynamic_keys = false;
    if encoding == grammar::Encoding::Named && !raw.is_empty() {
        for assignment in raw.split('&') {
            validate_unresolved_assignment(assignment, criteria, issues);
            let Some((name, value)) = assignment.split_once('=') else {
                if has_reference(assignment) {
                    dynamic_keys = true;
                } else {
                    literal_assignments.push(assignment.to_string());
                }
                continue;
            };
            if has_reference(name) {
                dynamic_keys = true;
                continue;
            }
            if !seen.insert(name) {
                issues.push(grammar::diagnostic(
                    &format!("{prefix}.{name}"),
                    "duplicate_key",
                    "duplicate assignment key",
                    Severity::Error,
                ));
            }
            if !has_reference(value) {
                literal_assignments.push(assignment.to_string());
                continue;
            }
            let Some(field) = fields.iter().find(|field| field.name == name) else {
                issues.push(grammar::diagnostic(
                    &format!("{prefix}.{name}"),
                    if criteria {
                        "unknown_criteria_key"
                    } else {
                        "unknown_parameter"
                    },
                    "Unknown dictionary key has an unresolved value.",
                    if criteria {
                        Severity::Incomplete
                    } else {
                        Severity::Error
                    },
                ));
                continue;
            };
            let literals = value
                .split(',')
                .filter(|value| !has_reference(value))
                .collect::<Vec<_>>();
            if field.definition.as_ref().is_some_and(|definition| {
                definition.cardinality == "MULTIPLE" || definition.kind == "list[int]"
            }) && !literals.is_empty()
            {
                literal_assignments.push(format!("{name}={}", literals.join(",")));
            } else {
                check_fields.retain(|field| field.name != name);
            }
        }
    }
    for field in &mut check_fields {
        if dynamic_keys {
            field.required = false;
        }
        if field.definition.as_ref().is_some_and(|definition| {
            !matches!(
                definition.kind.as_str(),
                "string" | "int" | "double" | "list[int]"
            ) || !matches!(definition.cardinality.as_str(), "SINGLE" | "MULTIPLE")
        }) {
            field.definition = None;
        }
    }
    let checked = if encoding == grammar::Encoding::Named {
        literal_assignments.join("&")
    } else {
        raw.to_string()
    };
    let values = if checked.is_empty() {
        BTreeMap::new()
    } else {
        let mut literal_issues = Vec::new();
        let values = grammar::parse_fields(
            &checked,
            &check_fields,
            encoding,
            criteria,
            &mut literal_issues,
        );
        issues.extend(
            literal_issues
                .into_iter()
                .filter(|issue| issue.code != "duplicate_key"),
        );
        values
    };
    grammar.emit_fields(&check_fields, &values, encoding, criteria, issues);
}

fn validate_unresolved_assignment(assignment: &str, criteria: bool, issues: &mut Vec<Diagnostic>) {
    if has_reference(assignment) && assignment.contains('=') {
        let mut syntax = Vec::new();
        grammar::parse_fields(
            assignment,
            &[],
            grammar::Encoding::Named,
            criteria,
            &mut syntax,
        );
        issues.extend(
            syntax
                .into_iter()
                .filter(|issue| issue.code == "invalid_assignment"),
        );
    }
}
