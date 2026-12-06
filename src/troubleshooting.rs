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
    /// Category key from `list_troubleshooting_facets`.
    pub category: Option<String>,
    /// Project key from `list_troubleshooting_facets`.
    pub project: Option<String>,
    /// Words that must all appear in the title, description, symptom, root cause,
    /// final solution or notes.
    pub text: Option<String>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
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

    /// `interface` is the Interface the caller resolved from `query.device`.
    pub fn search(&self, query: &SearchQuery, interface: Option<&str>) -> Result<SearchPage> {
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
                interface.is_none_or(|interface| {
                    guide.is_global() || contains(&guide.device_names, interface)
                })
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
        let (page, next_cursor) = window.apply(guides);
        Ok(SearchPage {
            guides: page.into_iter().map(|guide| self.summary(guide)).collect(),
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

#[cfg(test)]
mod tests {
    use super::*;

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
        library().search(&query, interface)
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
            seen.extend(ids(&page));
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(seen, [G4, G3, G2, G1]);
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

        let code = library.search(&query, None).err().map(|error| error.code());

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
                .search(&query, None)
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
}
