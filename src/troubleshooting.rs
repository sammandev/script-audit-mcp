//! Troubleshooting guides authored in the web catalog, read through its `mcp_v*` views.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{Error, Result, discovery::Window};

/// Which web view contract the guides were read from. `V1` carries only a guide's
/// first device, function and category, and no projects or feedback.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Contract {
    V2,
    V1,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, JsonSchema)]
pub struct Guide {
    pub id: i64,
    pub title: String,
    pub description: String,
    /// Primary category first.
    pub category_keys: Vec<String>,
    /// An empty name means the guide is Global.
    pub device_names: Vec<String>,
    pub function_names: Vec<String>,
    pub project_keys: Vec<String>,
    pub symptom: String,
    pub root_cause: String,
    pub final_solution: String,
    pub test_log_normal: String,
    pub test_log_debug: String,
    pub notes: String,
    /// `None` when the catalog does not expose feedback.
    pub helpful_count: Option<i64>,
    pub not_helpful_count: Option<i64>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, JsonSchema)]
pub struct Step {
    pub guide_id: i64,
    pub position: i64,
    pub title: String,
    pub instruction: String,
    pub script_snippet: String,
    pub verification: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, JsonSchema)]
pub struct Label {
    pub key: String,
    pub label: String,
    pub sort_order: i64,
}

/// Guides ordered by id, steps by `(guide_id, position)`, labels by `sort_order`.
#[derive(Clone, Debug, PartialEq)]
pub struct Library {
    pub contract: Contract,
    pub guides: Vec<Guide>,
    pub steps: Vec<Step>,
    pub categories: Vec<Label>,
    pub projects: Vec<Label>,
}

const DEFAULT_SEARCH_LIMIT: u32 = 20;
const MAX_SEARCH_LIMIT: u32 = 100;

fn check_limit(limit: Option<u32>, max: u32) -> Result<()> {
    match limit {
        Some(limit) if !(1..=max).contains(&limit) => Err(Error::InvalidInput {
            field: "limit".into(),
            message: format!("must be between 1 and {max}"),
        }),
        _ => Ok(()),
    }
}

#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchQuery {
    /// Script device or Interface. Global guides are always included.
    pub device: Option<String>,
    pub function: Option<String>,
    #[serde(skip)]
    #[schemars(skip)]
    pub category: Option<String>,
    /// Project key from `list_troubleshooting_facets`.
    pub project: Option<String>,
    /// Words that must all appear in the title, description, symptom, root cause,
    /// final solution or notes.
    pub text: Option<String>,
    #[serde(skip)]
    #[schemars(skip)]
    pub cursor: Option<String>,
    /// 1-100, default 20.
    pub limit: Option<u32>,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct GuideSummary {
    pub id: i64,
    pub title: String,
    pub category_keys: Vec<String>,
    pub device_names: Vec<String>,
    /// The guide applies to every device.
    pub global: bool,
    pub function_names: Vec<String>,
    pub project_keys: Vec<String>,
    pub symptom: String,
    pub step_count: usize,
    pub helpful_count: Option<i64>,
    pub not_helpful_count: Option<i64>,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct SearchPage {
    pub guides: Vec<GuideSummary>,
    /// Matches before `limit` was applied.
    pub total_matches: usize,
    #[serde(skip)]
    #[schemars(skip)]
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct FacetCount {
    pub key: String,
    pub label: String,
    pub guides: usize,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Facets {
    pub contract: Contract,
    pub guides: usize,
    pub categories: Vec<FacetCount>,
    pub projects: Vec<FacetCount>,
    /// The empty key is Global.
    pub devices: Vec<FacetCount>,
}

fn contains(values: &[String], wanted: &str) -> bool {
    values
        .iter()
        .any(|value| value.eq_ignore_ascii_case(wanted))
}

impl Guide {
    pub fn is_global(&self) -> bool {
        self.device_names.iter().any(String::is_empty)
    }
}

impl Library {
    fn summary(&self, guide: &Guide) -> GuideSummary {
        GuideSummary {
            id: guide.id,
            title: guide.title.clone(),
            category_keys: guide.category_keys.clone(),
            device_names: guide.device_names.clone(),
            global: guide.is_global(),
            function_names: guide.function_names.clone(),
            project_keys: guide.project_keys.clone(),
            symptom: guide.symptom.clone(),
            step_count: self
                .steps
                .iter()
                .filter(|step| step.guide_id == guide.id)
                .count(),
            helpful_count: guide.helpful_count,
            not_helpful_count: guide.not_helpful_count,
        }
    }

    fn require_projects(&self, project: Option<&str>) -> Result<()> {
        if project.is_some() && self.contract == Contract::V1 {
            return Err(Error::TroubleshootingProjectsUnavailable);
        }
        Ok(())
    }

    /// Registry order of the guide's primary category; unknown keys sort last.
    fn category_order(&self, guide: &Guide) -> i64 {
        guide
            .category_keys
            .first()
            .and_then(|key| self.categories.iter().find(|label| &label.key == key))
            .map_or(i64::MAX, |label| label.sort_order)
    }

    /// `devices` are the device tags the caller resolved from `query.device`; empty means no
    /// device filter. A guide matches when it carries any of them.
    pub fn search(&self, query: &SearchQuery, devices: &[&str]) -> Result<SearchPage> {
        check_limit(query.limit, MAX_SEARCH_LIMIT)?;
        let window = Window::new(
            query.cursor.as_deref(),
            query.limit,
            Some(DEFAULT_SEARCH_LIMIT),
        )?;
        self.require_projects(query.project.as_deref())?;
        let terms = query
            .text
            .as_deref()
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_lowercase)
            .collect::<Vec<_>>();
        let mut guides = self
            .guides
            .iter()
            .filter(|guide| {
                devices.is_empty()
                    || guide.is_global()
                    || devices
                        .iter()
                        .any(|device| contains(&guide.device_names, device))
            })
            .filter(|guide| {
                query
                    .function
                    .as_deref()
                    .is_none_or(|function| contains(&guide.function_names, function.trim()))
            })
            .filter(|guide| {
                query
                    .category
                    .as_deref()
                    .is_none_or(|category| contains(&guide.category_keys, category.trim()))
            })
            .filter(|guide| {
                query
                    .project
                    .as_deref()
                    .is_none_or(|project| contains(&guide.project_keys, project.trim()))
            })
            .filter(|guide| {
                if terms.is_empty() {
                    return true;
                }
                let text = [
                    &guide.title,
                    &guide.description,
                    &guide.symptom,
                    &guide.root_cause,
                    &guide.final_solution,
                    &guide.notes,
                ]
                .map(|field| field.to_lowercase())
                .join("\n");
                terms.iter().all(|term| text.contains(term))
            })
            .collect::<Vec<_>>();
        guides.sort_by_cached_key(|guide| {
            (
                self.category_order(guide),
                guide.title.to_lowercase(),
                guide.id,
            )
        });
        let total_matches = guides.len();
        let (page, next_cursor) = window.apply(guides);
        Ok(SearchPage {
            guides: page.into_iter().map(|guide| self.summary(guide)).collect(),
            total_matches,
            next_cursor,
        })
    }

    pub fn facets(&self) -> Facets {
        let count = |keys: fn(&Guide) -> &Vec<String>| {
            let mut counts = BTreeMap::<&str, usize>::new();
            for guide in &self.guides {
                let mut seen = keys(guide).iter().map(String::as_str).collect::<Vec<_>>();
                seen.sort_unstable();
                seen.dedup();
                for key in seen {
                    *counts.entry(key).or_default() += 1;
                }
            }
            counts
        };
        // Registry entries first in their order, then keys the registry does not know.
        let labelled = |labels: &[Label], mut counts: BTreeMap<&str, usize>| {
            let mut facets = labels
                .iter()
                .map(|label| FacetCount {
                    key: label.key.clone(),
                    label: label.label.clone(),
                    guides: counts.remove(label.key.as_str()).unwrap_or(0),
                })
                .collect::<Vec<_>>();
            facets.extend(counts.into_iter().map(|(key, guides)| FacetCount {
                key: key.into(),
                label: key.into(),
                guides,
            }));
            facets
        };
        Facets {
            contract: self.contract,
            guides: self.guides.len(),
            categories: labelled(&self.categories, count(|guide| &guide.category_keys)),
            projects: labelled(&self.projects, count(|guide| &guide.project_keys)),
            devices: count(|guide| &guide.device_names)
                .into_iter()
                .map(|(key, guides)| FacetCount {
                    key: key.into(),
                    label: if key.is_empty() { "Global" } else { key }.into(),
                    guides,
                })
                .collect(),
        }
    }
}

pub const MAX_LOG_BYTES: usize = 1_000_000;
const DEFAULT_LOG_LIMIT: u32 = 10;
const MAX_LOG_LIMIT: u32 = 50;
/// Shorter indicator lines (`FAIL`, `OK`) match almost any log.
const MIN_INDICATOR_CHARS: usize = 6;

#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LogQuery {
    /// The failing test log excerpt, at most 1,000,000 bytes.
    #[schemars(extend("x-inspector-text-upload" = true))]
    pub log: String,
    /// The Script line that failed. Supplies the device and function when they are not given.
    pub line: Option<String>,
    pub device: Option<String>,
    pub function: Option<String>,
    /// Project key from `list_troubleshooting_facets`.
    pub project: Option<String>,
    /// 1-50, default 10.
    pub limit: Option<u32>,
}

/// `strong`: a log indicator matched and the guide is for this device.
/// `partial`: a log indicator matched. `context_only`: no indicator matched,
/// the guide is only for the same device and function.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Strong,
    Partial,
    ContextOnly,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct LogMatch {
    #[serde(flatten)]
    pub guide: GuideSummary,
    pub confidence: Confidence,
    /// Guide indicator lines found in the log, verbatim.
    pub matched_indicators: Vec<String>,
    /// Usable indicator lines the guide has.
    pub indicator_count: usize,
    /// The guide names this device. Global guides do not count.
    pub device_match: bool,
    pub function_match: bool,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct LogMatches {
    pub matches: Vec<LogMatch>,
}

/// Lowercase with every whitespace run collapsed to one space. Digits are kept as written.
fn normalise(text: &str) -> String {
    text.split_whitespace()
        .map(str::to_lowercase)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Whether `indicator` appears in `log` without cutting a number short: `201` is not found in
/// `2010`, `1201`, or `201.5`.
fn occurs(log: &str, indicator: &str) -> bool {
    let digit = |text: &str, last: bool| {
        let mut chars = text.chars();
        if last {
            chars.next_back()
        } else {
            chars.next()
        }
        .is_some_and(|c| c.is_ascii_digit())
    };
    // Overlapping occurrences count: a rejected one must not hide a clean one that starts inside it.
    let mut starts = log
        .char_indices()
        .map(|(start, _)| start)
        .filter(|&start| log[start..].starts_with(indicator));
    starts.any(|start| {
        let (before, after) = (&log[..start], &log[start + indicator.len()..]);
        let joins_before = digit(indicator, false)
            && (digit(before, true)
                || before
                    .strip_suffix('.')
                    .is_some_and(|rest| digit(rest, true)));
        let joins_after = digit(indicator, true)
            && (digit(after, false)
                || after
                    .strip_prefix('.')
                    .is_some_and(|rest| digit(rest, false)));
        !joins_before && !joins_after
    })
}

impl Guide {
    /// `(verbatim, normalised)` indicator lines from the normal and debug logs, without repeats.
    fn indicators(&self) -> Vec<(&str, String)> {
        let mut indicators = Vec::<(&str, String)>::new();
        for line in self
            .test_log_normal
            .lines()
            .chain(self.test_log_debug.lines())
        {
            let line = line.trim();
            let normalised = normalise(line);
            if normalised.chars().count() >= MIN_INDICATOR_CHARS
                && !indicators.iter().any(|(_, known)| known == &normalised)
            {
                indicators.push((line, normalised));
            }
        }
        indicators
    }
}

impl Library {
    /// `devices` and `function` are what the caller resolved from the query's
    /// line or explicit arguments.
    pub fn match_log(
        &self,
        query: &LogQuery,
        devices: &[&str],
        function: Option<&str>,
    ) -> Result<LogMatches> {
        let invalid = |message: String| Error::InvalidInput {
            field: "log".into(),
            message,
        };
        if query.log.len() > MAX_LOG_BYTES {
            return Err(invalid(format!("must be at most {MAX_LOG_BYTES} bytes")));
        }
        let log = normalise(&query.log);
        if log.is_empty() {
            return Err(invalid("must not be blank".into()));
        }
        check_limit(query.limit, MAX_LOG_LIMIT)?;
        self.require_projects(query.project.as_deref())?;

        let mut matches = Vec::new();
        for guide in &self.guides {
            if let Some(project) = query.project.as_deref()
                && !contains(&guide.project_keys, project.trim())
            {
                continue;
            }
            let indicators = guide.indicators();
            let matched_indicators = indicators
                .iter()
                .filter(|(_, normalised)| occurs(&log, normalised))
                .map(|(verbatim, _)| verbatim.to_string())
                .collect::<Vec<_>>();
            let device_match = devices
                .iter()
                .any(|device| !device.is_empty() && contains(&guide.device_names, device));
            let function_match =
                function.is_some_and(|function| contains(&guide.function_names, function));
            let confidence = match (matched_indicators.is_empty(), device_match) {
                (false, true) => Confidence::Strong,
                (false, false) => Confidence::Partial,
                (true, true) if function_match => Confidence::ContextOnly,
                (true, _) => continue,
            };
            matches.push(LogMatch {
                guide: self.summary(guide),
                confidence,
                matched_indicators,
                indicator_count: indicators.len(),
                device_match,
                function_match,
            });
        }
        matches.sort_by_key(|found| {
            let votes =
                found.guide.helpful_count.unwrap_or(0) - found.guide.not_helpful_count.unwrap_or(0);
            (
                found.confidence,
                std::cmp::Reverse(found.matched_indicators.len()),
                std::cmp::Reverse(votes),
                found.guide.id,
            )
        });
        matches.truncate(query.limit.unwrap_or(DEFAULT_LOG_LIMIT) as usize);
        Ok(LogMatches { matches })
    }
}

/// One nonblank line of a step's script snippet.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SnippetLine {
    /// Prose or a commented-out line; nothing to validate.
    NotAScriptLine { line: String },
    /// A Script line. Relay it as usable only when `validation.status` is `valid`.
    Checked {
        line: String,
        validation: Box<crate::model::ValidationReport>,
    },
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct StepDetail {
    #[serde(flatten)]
    pub step: Step,
    pub snippet_validation: Vec<SnippetLine>,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct RelatedGuide {
    pub id: i64,
    pub title: String,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct GuideDetail {
    #[serde(flatten)]
    pub guide: Guide,
    /// The guide applies to every device.
    pub global: bool,
    pub steps: Vec<StepDetail>,
    /// Other guides for the same primary device, function and category.
    pub related_guides: Vec<RelatedGuide>,
}

fn check_snippet(snippet: &str, engine: &crate::Engine) -> Vec<SnippetLine> {
    snippet
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| {
            // The web editor accepts `#` notes in a snippet, so one is prose here even with a pipe in it.
            if crate::is_commented_line(line) || line.starts_with('#') || !line.contains('|') {
                return SnippetLine::NotAScriptLine { line: line.into() };
            }
            let validation = engine.validate_line(line, None).unwrap_or_else(|error| {
                let input_context = crate::script_input::classify_input(line);
                let effective_line = input_context.effective_line.clone();
                crate::model::ValidationReport {
                    line: line.into(),
                    effective_line: effective_line.clone(),
                    input_context,
                    dispatch_kind: crate::macro_dispatch::dispatch_kind(&effective_line),
                    status: crate::model::ValidationStatus::Invalid,
                    segments: effective_line.split('|').map(str::to_string).collect(),
                    diagnostics: vec![crate::model::Diagnostic {
                        field: "line".into(),
                        code: error.code().into(),
                        message: error.to_string(),
                        severity: crate::model::Severity::Error,
                        expected: None,
                        actual: None,
                        suggested_tool: None,
                        suggested_action: None,
                    }],
                    parsed: None,
                }
            });
            SnippetLine::Checked {
                line: line.into(),
                validation: Box::new(validation),
            }
        })
        .collect()
}

impl Library {
    /// The full guide with ordered steps; each step's script snippet is validated against `engine`.
    pub fn guide(&self, id: i64, engine: &crate::Engine) -> Result<GuideDetail> {
        let guide = self
            .guides
            .iter()
            .find(|guide| guide.id == id)
            .ok_or(Error::UnknownTroubleshootingGuide { id })?;
        let mut steps = self
            .steps
            .iter()
            .filter(|step| step.guide_id == id)
            .collect::<Vec<_>>();
        steps.sort_by_key(|step| step.position);
        let primary = |guide: &Guide| {
            [
                &guide.device_names,
                &guide.function_names,
                &guide.category_keys,
            ]
            .map(|values| values.first().map(|value| value.to_lowercase()))
        };
        let mut related_guides = self
            .guides
            .iter()
            .filter(|other| other.id != id && primary(other) == primary(guide))
            .map(|other| RelatedGuide {
                id: other.id,
                title: other.title.clone(),
            })
            .collect::<Vec<_>>();
        related_guides.sort_by_cached_key(|related| (related.title.to_lowercase(), related.id));
        Ok(GuideDetail {
            guide: guide.clone(),
            global: guide.is_global(),
            steps: steps
                .into_iter()
                .map(|step| StepDetail {
                    step: step.clone(),
                    snippet_validation: check_snippet(&step.script_snippet, engine),
                })
                .collect(),
            related_guides,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_schema_marks_text_upload() {
        let schema = serde_json::to_value(schemars::schema_for!(LogQuery)).unwrap();
        assert_eq!(schema["properties"]["log"]["type"], "string");
        assert_eq!(schema["properties"]["log"]["x-inspector-text-upload"], true);
        assert!(schema["properties"]["line"].get("x-inspector-text-upload").is_none());
    }

    fn guide(
        id: i64,
        title: &str,
        devices: &[&str],
        functions: &[&str],
        categories: &[&str],
    ) -> Guide {
        let owned = |values: &[&str]| values.iter().map(|value| value.to_string()).collect();
        Guide {
            id,
            title: title.into(),
            device_names: owned(devices),
            function_names: owned(functions),
            category_keys: owned(categories),
            helpful_count: Some(0),
            not_helpful_count: Some(0),
            ..Guide::default()
        }
    }

    fn label(key: &str, label: &str, sort_order: i64) -> Label {
        Label {
            key: key.into(),
            label: label.into(),
            sort_order,
        }
    }

    const G1: i64 = 1;
    const G2: i64 = 2;
    const G3: i64 = 3;
    const G4: i64 = 4;

    fn library() -> Library {
        let mut g1 = guide(
            G1,
            "TX power out of range",
            &["WIFI_TEST", "BT_TEST"],
            &["TX_MULTI_VERIFICATION", "RX_VERIFY"],
            &["measurement", "production"],
        );
        g1.project_keys = vec!["alpha".into(), "beta".into()];
        g1.symptom = "Power reading drifts".into();
        let mut g2 = guide(
            G2,
            "Main flow aborts",
            &[""],
            &["MAIN_FLOW"],
            &["execution"],
        );
        g2.notes = "Check the station prompt".into();
        let mut g3 = guide(
            G3,
            "SSH prompt never returns",
            &["SSH"],
            &["SENDSTR_AND_WAITSTR"],
            &["connection"],
        );
        g3.project_keys = vec!["alpha".into()];
        g3.root_cause = "Expected string mismatch".into();
        let g4 = guide(
            G4,
            "Login refused",
            &["SSH"],
            &["SENDSTR_AND_WAITSTR"],
            &["connection"],
        );
        Library {
            contract: Contract::V2,
            guides: vec![g1, g2, g3, g4],
            steps: vec![Step {
                guide_id: G3,
                position: 1,
                ..Step::default()
            }],
            categories: vec![
                label("connection", "Connection", 1),
                label("execution", "Execution", 2),
                label("measurement", "Measurement", 3),
                label("production", "Production", 4),
            ],
            projects: vec![label("alpha", "Alpha", 1), label("beta", "Beta", 2)],
        }
    }

    fn ids(page: &SearchPage) -> Vec<i64> {
        page.guides.iter().map(|guide| guide.id).collect()
    }

    fn search(query: SearchQuery, interface: Option<&str>) -> Result<SearchPage> {
        library().search(&query, interface.as_slice())
    }

    #[test]
    fn several_device_tags_match_a_guide_carrying_any_of_them() -> Result<()> {
        let mut literal = indicator_guide(1, &["DLLBENCH"], &["RUN"], "bench indicator");
        literal.project_keys = vec!["alpha".into()];
        let mut interface = indicator_guide(2, &["BENCH"], &["RUN"], "bench indicator");
        interface.project_keys = vec!["beta".into()];
        let mut library = log_library(vec![literal, interface]);
        library.projects = ["alpha", "beta"]
            .map(|key| Label {
                key: key.into(),
                label: key.into(),
                sort_order: 0,
            })
            .into();
        let devices = ["dllbench", "bench"];

        // A tag written like the literal in another project must not hide the Interface tag.
        let search = SearchQuery {
            project: Some("beta".into()),
            ..SearchQuery::default()
        };
        assert_eq!(ids(&library.search(&search, &devices)?), [2]);
        assert_eq!(
            ids(&library.search(&SearchQuery::default(), &devices)?),
            [1, 2]
        );
        let query = LogQuery {
            project: Some("beta".into()),
            ..log("BENCH  indicator")
        };
        let found = library.match_log(&query, &devices, None)?;
        assert_eq!(found.matches.len(), 1);
        assert_eq!(found.matches[0].guide.id, 2);
        assert_eq!(found.matches[0].confidence, Confidence::Strong);
        Ok(())
    }

    #[test]
    fn search_finds_multi_tag_guides_under_every_tag() -> Result<()> {
        assert_eq!(
            ids(&search(SearchQuery::default(), Some("bt_test"))?),
            [G2, G1]
        );
        let production = SearchQuery {
            category: Some("Production".into()),
            ..SearchQuery::default()
        };
        assert_eq!(ids(&search(production, None)?), [G1]);
        let second_function = SearchQuery {
            function: Some("rx_verify".into()),
            ..SearchQuery::default()
        };
        assert_eq!(ids(&search(second_function, None)?), [G1]);
        let project = SearchQuery {
            project: Some("beta".into()),
            ..SearchQuery::default()
        };
        assert_eq!(ids(&search(project, None)?), [G1]);
        Ok(())
    }

    #[test]
    fn search_includes_and_labels_global_guides() -> Result<()> {
        let page = search(SearchQuery::default(), Some("SSH"))?;

        let flags = page
            .guides
            .iter()
            .map(|guide| (guide.id, guide.global))
            .collect::<Vec<_>>();
        assert_eq!(flags, [(G4, false), (G3, false), (G2, true)]);
        assert_eq!(page.guides[1].step_count, 1);
        Ok(())
    }

    #[test]
    fn search_text_requires_every_term() -> Result<()> {
        let text = |text: &str| SearchQuery {
            text: Some(text.into()),
            ..SearchQuery::default()
        };
        // "prompt" is in G3's title and G2's notes; "mismatch" only in G3's root cause.
        assert_eq!(ids(&search(text("Prompt  MISMATCH"), None)?), [G3]);
        assert_eq!(ids(&search(text("prompt"), None)?), [G3, G2]);
        assert_eq!(ids(&search(text("drifts"), None)?), [G1]);
        assert!(ids(&search(text("nonexistent"), None)?).is_empty());
        Ok(())
    }

    #[test]
    fn search_orders_by_category_sort_order_then_title_and_pages() -> Result<()> {
        let mut seen = Vec::new();
        let mut cursor = None;
        loop {
            let page = search(
                SearchQuery {
                    limit: Some(1),
                    cursor: cursor.clone(),
                    ..SearchQuery::default()
                },
                None,
            )?;
            assert_eq!(page.total_matches, 4);
            assert!(
                serde_json::to_value(&page).is_ok_and(|value| value.get("next_cursor").is_none())
            );
            seen.extend(ids(&page));
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(seen, [G4, G3, G2, G1]);
        for removed in ["category", "cursor"] {
            assert!(
                serde_json::from_value::<SearchQuery>(serde_json::json!({(removed): "old"}))
                    .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn search_rejects_project_filter_on_v1() {
        let mut library = library();
        library.contract = Contract::V1;
        let query = SearchQuery {
            project: Some("alpha".into()),
            ..SearchQuery::default()
        };

        let code = library.search(&query, &[]).err().map(|error| error.code());

        assert_eq!(code, Some("troubleshooting_projects_unavailable"));
    }

    #[test]
    fn search_rejects_bad_limit() {
        for limit in [0, 101] {
            let query = SearchQuery {
                limit: Some(limit),
                ..SearchQuery::default()
            };
            let code = library()
                .search(&query, &[])
                .err()
                .map(|error| error.code());
            assert_eq!(code, Some("invalid_input"));
        }
    }

    #[test]
    fn facets_count_each_tag_once_per_guide() {
        let mut library = library();
        library.guides[0].device_names.push("WIFI_TEST".into());
        library.guides[3].category_keys = vec!["unregistered".into()];

        let facets = library.facets();

        let counts = |facets: &[FacetCount]| {
            facets
                .iter()
                .map(|facet| (facet.key.clone(), facet.label.clone(), facet.guides))
                .collect::<Vec<_>>()
        };
        let row =
            |key: &str, label: &str, guides: usize| (key.to_string(), label.to_string(), guides);
        assert_eq!(facets.guides, 4);
        assert_eq!(
            counts(&facets.devices),
            [
                row("", "Global", 1),
                row("BT_TEST", "BT_TEST", 1),
                row("SSH", "SSH", 2),
                row("WIFI_TEST", "WIFI_TEST", 1),
            ]
        );
        assert_eq!(
            counts(&facets.categories),
            [
                row("connection", "Connection", 1),
                row("execution", "Execution", 1),
                row("measurement", "Measurement", 1),
                row("production", "Production", 1),
                row("unregistered", "unregistered", 1),
            ]
        );
        assert_eq!(
            counts(&facets.projects),
            [row("alpha", "Alpha", 2), row("beta", "Beta", 1)]
        );
    }

    fn indicator_guide(id: i64, devices: &[&str], functions: &[&str], normal: &str) -> Guide {
        let mut guide = guide(
            id,
            &format!("Guide {id}"),
            devices,
            functions,
            &["connection"],
        );
        guide.test_log_normal = normal.into();
        guide
    }

    fn log_library(guides: Vec<Guide>) -> Library {
        Library {
            guides,
            steps: Vec::new(),
            ..library()
        }
    }

    fn log(text: &str) -> LogQuery {
        LogQuery {
            log: text.into(),
            ..LogQuery::default()
        }
    }

    #[test]
    fn log_match_returns_matched_indicator_lines_as_evidence() -> Result<()> {
        let mut guide = indicator_guide(
            1,
            &["SSH"],
            &["SENDSTR"],
            "ERRCODE:201\n  wait prompt timeout ",
        );
        guide.test_log_debug = "wait prompt timeout\n\n".into();
        let library = log_library(vec![guide]);

        let found = library.match_log(&log("[12:00] Wait  prompt\ttimeout\r\nnext"), &[], None)?;

        assert_eq!(found.matches.len(), 1);
        assert_eq!(found.matches[0].guide.id, 1);
        assert_eq!(found.matches[0].matched_indicators, ["wait prompt timeout"]);
        assert_eq!(found.matches[0].indicator_count, 2);
        Ok(())
    }

    #[test]
    fn log_match_ignores_short_indicators() -> Result<()> {
        let library = log_library(vec![indicator_guide(
            1,
            &["SSH"],
            &["SENDSTR"],
            "FAIL\n ok  ",
        )]);

        let found = library.match_log(&log("FAIL FAIL ok FAIL"), &[], None)?;

        assert!(found.matches.is_empty());
        Ok(())
    }

    #[test]
    fn log_match_never_blurs_digits() -> Result<()> {
        let library = log_library(vec![indicator_guide(
            1,
            &["SSH"],
            &["SENDSTR"],
            "ERRCODE:201",
        )]);

        assert!(
            library
                .match_log(&log("x ERRCODE:104 y"), &[], None)?
                .matches
                .is_empty()
        );
        assert_eq!(
            library
                .match_log(&log("x errcode:201 y"), &[], None)?
                .matches
                .len(),
            1
        );
        let overlapping = log_library(vec![indicator_guide(1, &["SSH"], &["SENDSTR"], "0 err 0")]);
        assert_eq!(
            overlapping
                .match_log(&log("10 err 0 err 0"), &[], None)?
                .matches
                .len(),
            1
        );
        // A longer number that merely contains the indicator's number is a different value.
        for other in [
            "x ERRCODE:2010 y",
            "x ERRCODE:201.5",
            "ERRCODE:2010\nERRCODE:12010",
        ] {
            assert!(
                library
                    .match_log(&log(other), &[], None)?
                    .matches
                    .is_empty(),
                "{other}"
            );
        }
        for same in [
            "ERRCODE:201",
            "ERRCODE:2010 then ERRCODE:201.",
            "ERRCODE:201ms",
        ] {
            assert_eq!(
                library.match_log(&log(same), &[], None)?.matches.len(),
                1,
                "{same}"
            );
        }
        Ok(())
    }

    #[test]
    fn log_match_confidence_levels() -> Result<()> {
        let library = log_library(vec![
            indicator_guide(1, &["SSH"], &["SENDSTR"], "wait prompt timeout"),
            indicator_guide(2, &["TELNET"], &["OTHER"], "wait prompt timeout"),
            indicator_guide(3, &["SSH"], &["SENDSTR"], "unrelated indicator"),
            indicator_guide(4, &["SSH"], &["OTHER"], "unrelated indicator"),
            indicator_guide(5, &["TELNET"], &["SENDSTR"], ""),
        ]);

        let found = library.match_log(&log("wait prompt timeout"), &["ssh"], Some("sendstr"))?;

        let levels = found
            .matches
            .iter()
            .map(|found| {
                (
                    found.guide.id,
                    found.confidence,
                    found.device_match,
                    found.function_match,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            levels,
            [
                (1, Confidence::Strong, true, true),
                (2, Confidence::Partial, false, false),
                (3, Confidence::ContextOnly, true, true),
            ]
        );
        Ok(())
    }

    #[test]
    fn log_match_global_guides_do_not_count_as_device_match() -> Result<()> {
        let library = log_library(vec![indicator_guide(
            1,
            &[""],
            &["MAIN_FLOW"],
            "wait prompt timeout",
        )]);

        let found = library.match_log(&log("wait prompt timeout"), &["SSH"], None)?;

        assert!(!found.matches[0].device_match);
        assert!(found.matches[0].guide.global);
        assert_eq!(found.matches[0].confidence, Confidence::Partial);
        Ok(())
    }

    #[test]
    fn log_match_ranks_by_confidence_then_hits_then_votes() -> Result<()> {
        let mut liked = indicator_guide(1, &["TELNET"], &["OTHER"], "first indicator");
        liked.helpful_count = Some(5);
        let mut disliked = indicator_guide(2, &["TELNET"], &["OTHER"], "first indicator");
        disliked.not_helpful_count = Some(3);
        let two_hits = indicator_guide(
            3,
            &["TELNET"],
            &["OTHER"],
            "first indicator\nsecond indicator",
        );
        let strong = indicator_guide(4, &["SSH"], &["OTHER"], "first indicator");
        let library = log_library(vec![disliked, liked, two_hits, strong]);
        let query = log("first indicator\nsecond indicator");

        let found = library.match_log(&query, &["SSH"], None)?;
        let order = |found: &LogMatches| {
            found
                .matches
                .iter()
                .map(|found| found.guide.id)
                .collect::<Vec<_>>()
        };
        assert_eq!(order(&found), [4, 3, 1, 2]);

        let limited = library.match_log(
            &LogQuery {
                limit: Some(2),
                ..query
            },
            &["SSH"],
            None,
        )?;
        assert_eq!(order(&limited), [4, 3]);
        Ok(())
    }

    #[test]
    fn log_match_filters_by_project() -> Result<()> {
        let mut alpha = indicator_guide(1, &["SSH"], &["SENDSTR"], "first indicator");
        alpha.project_keys = vec!["alpha".into()];
        let mut library = log_library(vec![
            alpha,
            indicator_guide(2, &["SSH"], &["SENDSTR"], "first indicator"),
        ]);
        let query = LogQuery {
            project: Some("Alpha".into()),
            ..log("first indicator")
        };

        let found = library.match_log(&query, &[], None)?;
        assert_eq!(found.matches.len(), 1);
        assert_eq!(found.matches[0].guide.id, 1);

        library.contract = Contract::V1;
        let code = library
            .match_log(&query, &[], None)
            .err()
            .map(|error| error.code());
        assert_eq!(code, Some("troubleshooting_projects_unavailable"));
        Ok(())
    }

    #[test]
    fn log_match_rejects_empty_and_oversized_logs() {
        let library = log_library(vec![indicator_guide(
            1,
            &["SSH"],
            &["SENDSTR"],
            "first indicator",
        )]);
        let oversized = "x".repeat(MAX_LOG_BYTES + 1);
        for text in [" \n\t", oversized.as_str()] {
            let error = library.match_log(&log(text), &[], None).err();
            assert!(
                matches!(&error, Some(Error::InvalidInput { field, .. }) if field == "log"),
                "{error:?}"
            );
        }
        for limit in [0, 51] {
            let query = LogQuery {
                limit: Some(limit),
                ..log("first indicator")
            };
            let code = library
                .match_log(&query, &[], None)
                .err()
                .map(|error| error.code());
            assert_eq!(code, Some("invalid_input"));
        }
    }
}
