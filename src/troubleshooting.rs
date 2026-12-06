//! Troubleshooting guides authored in the web catalog, read through its `mcp_v*` views.

use schemars::JsonSchema;
use serde::Serialize;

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
