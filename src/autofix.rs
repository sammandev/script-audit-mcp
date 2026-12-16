use std::collections::{BTreeMap, HashMap};

use schemars::JsonSchema;
use script_checker::parser::common::{
    invalid_flow_section_kind, is_ignored_line, label_without_retry, parse_any_section,
    parse_flow_section, section_name,
};
use serde::Serialize;

use crate::{
    Engine, Result,
    bundle::{self, BundleFile, BundleReport, ValidateBundleRequest},
    devices,
    model::ValidationReport,
};

#[derive(Serialize, JsonSchema)]
pub(crate) struct LinePreview {
    original: String,
    corrected: String,
    changed: bool,
    validation: Option<ValidationReport>,
    validation_error: Option<String>,
}

/// The Script device and Function a scoped snapshot must hold for `line_with_interfaces`:
/// the corrected DLL device when an Interface alias would rewrite the line, else the
/// line's own fields. `None` when the line carries no resolvable device.
pub(crate) fn snapshot_target(
    line: &str,
    interfaces: &[(String, String)],
) -> Option<(String, String)> {
    if crate::is_commented_line(line) || !crate::is_supported_line_width(line.split('|').count()) {
        return None;
    }
    let (device, remainder) = line.split_once('|')?;
    let function = remainder.split('|').next().unwrap_or_default();
    correction_candidate(device, interfaces)
        .map(|candidate| (candidate, function.to_string()))
        .or_else(|| {
            crate::device_target(device)
                .ok()
                .map(|_| (device.to_string(), function.to_string()))
        })
}

fn correction_candidate(device: &str, interfaces: &[(String, String)]) -> Option<String> {
    let (base, suffix) = match device.split_once('#') {
        Some((base, mode @ ("QUICK" | "PROXY"))) => (base, Some(mode)),
        Some(_) => (device, None),
        None => (device, None),
    };
    let matched = devices::resolve(base, interfaces).ok()?;
    if matched.matched_by == devices::MatchedBy::Interface
        && matched.script_device.starts_with("DLL")
    {
        let mode = suffix.map(|mode| format!("#{mode}")).unwrap_or_default();
        Some(format!("{}{mode}", matched.script_device))
    } else {
        None
    }
}

pub(crate) fn line_with_interfaces(
    engine: &Engine,
    line: &str,
    device_scope: Option<&str>,
    interfaces: &[(String, String)],
) -> LinePreview {
    let mut corrected = line.to_string();
    if !crate::is_commented_line(line)
        && crate::is_supported_line_width(line.split('|').count())
        && let Some((device, remainder)) = line.split_once('|')
        && let Some(candidate) = correction_candidate(device, interfaces)
    {
        let function = remainder.split('|').next().unwrap_or_default();
        if engine.resolve_function(&candidate, function).is_ok() {
            corrected = format!("{candidate}|{remainder}");
        }
    }
    let (validation, validation_error) = match engine.validate_line(&corrected, device_scope) {
        Ok(report) => (Some(report), None),
        Err(error) => (None, Some(error.to_string())),
    };
    LinePreview {
        original: line.to_string(),
        changed: corrected != line,
        corrected,
        validation,
        validation_error,
    }
}

#[derive(Serialize)]
pub(crate) struct BundleChange {
    file: String,
    line: usize,
    from: String,
    to: String,
}

#[derive(Serialize)]
pub(crate) struct BundlePreview {
    original_files: Vec<BundleFile>,
    corrected_files: Vec<BundleFile>,
    changes: Vec<BundleChange>,
    validation: BundleReport,
}

const CONTROL_TOKENS: [&str; 5] = ["NEXT", "QUIT", "FAIL", "PASS", "END"];
const MIN_FIELD_COUNT: usize = 7;
const MAX_FIELD_COUNT: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
enum QuoteState {
    Closed,
    Unterminated,
    Unquoted,
}

pub(crate) fn bundle(engine: &Engine, request: ValidateBundleRequest) -> Result<BundlePreview> {
    let original = bundle::validate(request.clone(), engine)?;
    let interfaces = devices::interfaces(&engine.snapshot.functions);
    let labels = section_labels(&original);
    let macros = macro_names(&original);
    let mut replacements = BTreeMap::new();
    let mut changes = Vec::new();
    for file in &request.files {
        if !is_script_file(&file.name) {
            continue;
        }
        let file_key = file.name.to_lowercase();
        let mut section = String::new();
        for (index, source_line) in file.text.split_inclusive('\n').enumerate() {
            let line = index + 1;
            let body = source_line
                .strip_suffix("\r\n")
                .or_else(|| source_line.strip_suffix('\n'))
                .or_else(|| source_line.strip_suffix('\r'))
                .unwrap_or(source_line);
            if let Some(header) = parse_any_section(body) {
                section = section_name(&header).0;
                let flow_header =
                    parse_flow_section(body).is_some() || invalid_flow_section_kind(body).is_some();
                if !flow_header && let Some(fixed) = fix_retry_suffix(&header) {
                    let corrected = format!("[{fixed}]");
                    replacements.insert((file.name.clone(), line), corrected.clone());
                    changes.push(BundleChange {
                        file: file.name.clone(),
                        line,
                        from: body.to_string(),
                        to: corrected,
                    });
                }
                continue;
            }
            if is_ignored_line(body) || section.is_empty() {
                continue;
            }
            let Some(corrected) = repair_line(
                engine,
                body,
                &file_key,
                &section,
                &labels,
                &macros,
                &interfaces,
            ) else {
                continue;
            };
            if corrected != body {
                replacements.insert((file.name.clone(), line), corrected.clone());
                changes.push(BundleChange {
                    file: file.name.clone(),
                    line,
                    from: body.to_string(),
                    to: corrected,
                });
            }
        }
    }
    let original_files = request.files.clone();
    let mut corrected_request = request;
    for file in &mut corrected_request.files {
        let mut text = String::new();
        for (index, source_line) in file.text.split_inclusive('\n').enumerate() {
            if let Some(replacement) = replacements.get(&(file.name.clone(), index + 1)) {
                text.push_str(replacement);
                if source_line.ends_with("\r\n") {
                    text.push_str("\r\n");
                } else if source_line.ends_with('\n') {
                    text.push('\n');
                }
            } else {
                text.push_str(source_line);
            }
        }
        file.text = text;
    }
    let validation = bundle::validate(corrected_request.clone(), engine)?;
    Ok(BundlePreview {
        original_files,
        corrected_files: corrected_request.files,
        changes,
        validation,
    })
}

fn is_script_file(name: &str) -> bool {
    name.eq_ignore_ascii_case("MAIN_FLOW.ini") || name.eq_ignore_ascii_case("MACRO_LIST.ini")
}

/// Label bases per `(file, section)` collected from the validated report. Bases are
/// retry-stripped and normalized for the malformed `#Retry<N>` suffix the repair
/// pass rewrites, so path targets can match labels whose suffix was broken.
fn section_labels(report: &BundleReport) -> HashMap<(String, String), Vec<String>> {
    let mut labels: HashMap<(String, String), Vec<String>> = HashMap::new();
    for section in &report.script_sections {
        let key = (section.file.to_lowercase(), section.name.to_lowercase());
        let bases = labels.entry(key).or_default();
        for row in &section.rows {
            let fixed = fix_retry_suffix(&row.label).unwrap_or_else(|| row.label.clone());
            let base = label_without_retry(&fixed);
            if !base.is_empty() && !bases.iter().any(|known| known.eq_ignore_ascii_case(&base)) {
                bases.push(base);
            }
        }
    }
    labels
}

fn macro_names(report: &BundleReport) -> Vec<String> {
    report
        .script_sections
        .iter()
        .filter(|section| section.file.eq_ignore_ascii_case("MACRO_LIST.ini"))
        .map(|section| section.name.clone())
        .collect()
}

/// Applies every unambiguous repair to one source line inside a script file.
/// Returns the corrected line, or `None` when nothing safe can change.
fn repair_line(
    engine: &Engine,
    body: &str,
    file_key: &str,
    section: &str,
    labels: &HashMap<(String, String), Vec<String>>,
    macros: &[String],
    interfaces: &[(String, String)],
) -> Option<String> {
    let eq = body.find('=')?;
    let label_raw = body[..eq].trim();
    if label_raw.is_empty() {
        return None;
    }
    let after_eq = &body[eq + 1..];
    let value = after_eq.trim();
    if value.is_empty() {
        return None;
    }
    let (payload, quote) = if let Some(rest) = value.strip_prefix('"') {
        if !rest.is_empty() && rest.ends_with('"') {
            (&rest[..rest.len() - 1], QuoteState::Closed)
        } else if rest.contains('"') {
            return None;
        } else {
            (rest, QuoteState::Unterminated)
        }
    } else if value.contains('|') {
        (value, QuoteState::Unquoted)
    } else {
        return None;
    };
    if !payload.contains('|') {
        return (quote == QuoteState::Unterminated).then(|| format!("{}\"", body.trim_end()));
    }
    let mut fields: Vec<String> = payload.split('|').map(|f| f.trim().to_string()).collect();
    if !(MIN_FIELD_COUNT..=MAX_FIELD_COUNT).contains(&fields.len()) {
        return (quote == QuoteState::Unterminated).then(|| format!("{}\"", body.trim_end()));
    }

    let fixed_label = fix_retry_suffix(label_raw).unwrap_or_else(|| label_raw.to_string());
    let label_changed = fixed_label != label_raw;
    let mut fields_changed = false;

    let device = fields[0].clone();
    let function = fields[1].clone();
    let mut new_device = device.clone();
    let mut new_function = function.clone();
    if device.eq_ignore_ascii_case("MACRO") {
        if let Some(name) = fuzzy_unique(&function, macros) {
            new_function = name;
        }
    } else {
        if let Some(candidate) = correction_candidate(&device, interfaces)
            && engine.resolve_function(&candidate, &function).is_ok()
        {
            new_device = candidate;
        }
        if engine.resolve_function(&new_device, &new_function).is_err()
            && let Ok(catalog) = engine.unscored_functions(Some(&new_device))
        {
            let names: Vec<String> = catalog
                .iter()
                .map(|function| function.name.clone())
                .collect();
            if let Some(name) = fuzzy_unique(&new_function, &names) {
                new_function = name;
            }
        }
    }
    if new_device != device {
        fields[0] = new_device;
        fields_changed = true;
    }
    if new_function != function {
        fields[1] = new_function;
        fields_changed = true;
    }

    let section_labels = labels
        .get(&(file_key.to_string(), section.to_lowercase()))
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    for index in [5usize, 6] {
        let target = fields[index].clone();
        if target.is_empty() || has_reference(&target) {
            continue;
        }
        let upper = target.to_ascii_uppercase();
        if CONTROL_TOKENS.contains(&upper.as_str()) {
            if upper != target {
                fields[index] = upper;
                fields_changed = true;
            }
            continue;
        }
        let (base, suffix) = split_path_target(&target);
        if base.is_empty() {
            continue;
        }
        if let Some(canonical) = fuzzy_unique(base, section_labels) {
            let repaired = format!("{canonical}{suffix}");
            if repaired != target {
                fields[index] = repaired;
                fields_changed = true;
            }
        }
    }

    if !fields_changed && !label_changed {
        match quote {
            QuoteState::Closed => return None,
            QuoteState::Unterminated => return Some(format!("{}\"", body.trim_end())),
            QuoteState::Unquoted => {}
        }
    }

    let value_start = eq + 1 + (after_eq.len() - after_eq.trim_start().len());
    let payload_text = if fields_changed {
        fields.join("|")
    } else {
        payload.to_string()
    };
    let mut corrected = String::with_capacity(body.len() + 2);
    if label_changed {
        let lead = body[..eq].len() - body[..eq].trim_start().len();
        let trail = eq - (body[..eq].len() - body[..eq].trim_end().len());
        corrected.push_str(&body[..lead]);
        corrected.push_str(&fixed_label);
        corrected.push_str(&body[trail..value_start]);
    } else {
        corrected.push_str(&body[..value_start]);
    }
    corrected.push('"');
    corrected.push_str(&payload_text);
    corrected.push('"');
    Some(corrected)
}

/// Rewrites a malformed `#Retry<N>` row-label suffix (missing colon) to `#Retry:N`.
fn fix_retry_suffix(label: &str) -> Option<String> {
    let hash = label.rfind('#')?;
    let suffix = &label[hash + 1..];
    let digits = suffix
        .strip_prefix("Retry")
        .or_else(|| suffix.strip_prefix("RETRY"))?;
    if digits.is_empty() || !digits.chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    Some(format!("{}#Retry:{digits}", &label[..hash]))
}

/// Splits a branch target into its label base and any `#Retry:N` suffix.
fn split_path_target(target: &str) -> (&str, &str) {
    let text = target.trim();
    let lower = text.to_ascii_lowercase();
    if let Some(index) = lower.rfind("#retry:") {
        let digits = &text[index + "#Retry:".len()..];
        if !digits.is_empty() && digits.chars().all(|ch| ch.is_ascii_digit()) {
            return (text[..index].trim_end(), &text[index..]);
        }
    }
    (text, "")
}

fn has_reference(value: &str) -> bool {
    value
        .match_indices('*')
        .any(|(index, _)| value.as_bytes().get(index + 2) == Some(&b':'))
}

/// Returns the single unambiguous candidate: an exact case-insensitive match, or the
/// unique nearest label within a small edit distance. Anything else stays untouched.
fn fuzzy_unique(target: &str, candidates: &[String]) -> Option<String> {
    let mut exact: Vec<&String> = candidates
        .iter()
        .filter(|candidate| candidate.eq_ignore_ascii_case(target))
        .collect();
    exact.sort_by_key(|candidate| candidate.to_lowercase());
    exact.dedup_by(|left, right| left.eq_ignore_ascii_case(right));
    match exact.len() {
        1 => return Some(exact[0].clone()),
        0 => {}
        _ => return None,
    }
    let limit = if target.chars().count() <= 4 { 1 } else { 2 };
    let target_lower = target.to_lowercase();
    let mut best: Option<(usize, &String)> = None;
    let mut tied = false;
    for candidate in candidates {
        let distance = edit_distance(&target_lower, &candidate.to_lowercase());
        if distance == 0 || distance > limit {
            continue;
        }
        match best {
            None => {
                best = Some((distance, candidate));
                tied = false;
            }
            Some((best_distance, _)) if distance < best_distance => {
                best = Some((distance, candidate));
                tied = false;
            }
            Some((best_distance, _)) if distance == best_distance => tied = true,
            _ => {}
        }
    }
    if tied {
        None
    } else {
        best.map(|(_, candidate)| candidate.clone())
    }
}

fn edit_distance(left: &str, right: &str) -> usize {
    let left: Vec<char> = left.chars().collect();
    let right: Vec<char> = right.chars().collect();
    let mut previous: Vec<usize> = (0..=right.len()).collect();
    let mut current = vec![0; right.len() + 1];
    for (left_index, left_char) in left.iter().enumerate() {
        current[0] = left_index + 1;
        for (right_index, right_char) in right.iter().enumerate() {
            let substitution = usize::from(left_char != right_char);
            current[right_index + 1] = (previous[right_index + 1] + 1)
                .min(current[right_index] + 1)
                .min(previous[right_index] + substitution);
        }
        previous.clone_from(&current);
    }
    previous[right.len()]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bundle::BundleDialect,
        model::{Function, Snapshot},
    };

    fn engine() -> Engine {
        Engine::new(Snapshot {
            functions: vec![
                Function {
                    source: "BUILT-IN".into(),
                    interface: "SSH".into(),
                    name: "OPEN".into(),
                    ..Function::default()
                },
                Function {
                    source: "DLL".into(),
                    interface: "WIFI_TEST".into(),
                    name: "TX_MULTI_VERIFICATION".into(),
                    ..Function::default()
                },
            ],
            ..Snapshot::default()
        })
    }

    fn request(files: Vec<(&str, &str)>) -> ValidateBundleRequest {
        ValidateBundleRequest {
            files: files
                .into_iter()
                .map(|(name, text)| BundleFile {
                    name: name.into(),
                    text: text.into(),
                })
                .collect(),
            selected_flow: "[TEST FLOW:Normal]".into(),
            dialect: BundleDialect::Standard,
            device_scope: None,
            dut_slot: None,
            runtime_bindings: Vec::new(),
            sensitive_values: Vec::new(),
            include_source_excerpt: false,
        }
    }

    const MAIN: &str = concat!(
        "[TEST FLOW:Normal]\n",
        "RUN=\"RUN\"\n",
        "[RUN]\n",
        "ONE=\"WIFI_TEST|TX_MULTI_VERIFICATION|NULL|NULL|100|NEXT|FAIL\"\n",
        "TWO=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|NULL|NULL|100|step_two|next\"\n",
        "STEP_TWO=\"SSH|OPEN|NULL|NULL|50|NEXT|FAIL\"\n",
    );

    #[test]
    fn repairs_device_function_and_path_columns() -> Result<()> {
        let preview = bundle(&engine(), request(vec![("MAIN_FLOW.ini", MAIN)]))?;
        assert_eq!(preview.changes.len(), 2);
        let corrected = &preview.corrected_files[0].text;
        assert!(
            corrected
                .contains("ONE=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|NULL|NULL|100|NEXT|FAIL\"")
        );
        assert!(
            corrected
                .contains("TWO=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|NULL|NULL|100|STEP_TWO|NEXT\"")
        );
        assert!(corrected.contains("STEP_TWO=\"SSH|OPEN|NULL|NULL|50|NEXT|FAIL\""));
        Ok(())
    }

    #[test]
    fn repairs_unterminated_and_unquoted_rows() -> Result<()> {
        let main = concat!(
            "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n",
            "OPEN=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|NULL|NULL|100|NEXT|FAIL\n",
            "RAW=DLLWIFI_TEST|TX_MULTI_VERIFICATION|NULL|NULL|100|NEXT|FAIL\n",
            "DATA = plain value\n",
        );
        let preview = bundle(&engine(), request(vec![("MAIN_FLOW.ini", main)]))?;
        assert_eq!(preview.changes.len(), 2);
        let corrected = &preview.corrected_files[0].text;
        assert!(
            corrected
                .contains("OPEN=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|NULL|NULL|100|NEXT|FAIL\"")
        );
        assert!(
            corrected
                .contains("RAW=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|NULL|NULL|100|NEXT|FAIL\"")
        );
        assert!(corrected.contains("DATA = plain value\n"));
        Ok(())
    }

    #[test]
    fn repairs_function_name_and_retry_suffix_typos() -> Result<()> {
        let main = concat!(
            "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n",
            "TYPO=\"DLLWIFI_TEST|TX_MULTI_VERIFICATIO|NULL|NULL|100|NEXT|FAIL\"\n",
            "WEIRD#Retry2 = \"DLLWIFI_TEST|TX_MULTI_VERIFICATION|NULL|NULL|100|NEXT|FAIL\"\n",
            "JUMP=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|NULL|NULL|100|WEIRD|FAIL\"\n",
        );
        let preview = bundle(&engine(), request(vec![("MAIN_FLOW.ini", main)]))?;
        let corrected = &preview.corrected_files[0].text;
        assert!(corrected.contains("TX_MULTI_VERIFICATION|"));
        assert!(corrected.contains("WEIRD#Retry:2 = \"DLLWIFI_TEST|"));
        assert!(corrected.contains("100|WEIRD|FAIL"));
        Ok(())
    }

    #[test]
    fn leaves_ambiguous_or_unsupported_rows_unchanged() -> Result<()> {
        let main = concat!(
            "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n",
            "SHORT=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|NULL|NULL|100|NEXT\"\n",
            "EXTRA=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|NULL|NULL|100|NEXT|FAIL|ERRCODE:1|junk\"\n",
            "LOOP=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|NULL|NULL|100|SHORT|FAIL\"\n",
        );
        let preview = bundle(&engine(), request(vec![("MAIN_FLOW.ini", main)]))?;
        assert!(preview.changes.is_empty());
        Ok(())
    }

    #[test]
    fn builtin_device_wins_when_interface_names_collide() {
        let engine = Engine::new(Snapshot {
            functions: vec![
                Function {
                    source: "BUILT-IN".into(),
                    interface: "WIFI_TEST".into(),
                    name: "RUN".into(),
                    ..Function::default()
                },
                Function {
                    source: "DLL".into(),
                    interface: "WIFI_TEST".into(),
                    name: "RUN".into(),
                    ..Function::default()
                },
            ],
            ..Snapshot::default()
        });
        let source = "WIFI_TEST|RUN|NULL|NULL|100";
        let preview = line_with_interfaces(
            &engine,
            source,
            None,
            &devices::interfaces(&engine.snapshot.functions),
        );
        assert_eq!(preview.corrected, source);
        assert!(!preview.changed);
    }
}
