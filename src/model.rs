use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema)]
#[serde(default)]
pub struct Function {
    pub source: String,
    pub interface: String,
    pub name: String,
    pub description: String,
    pub convention: Option<i64>,
    pub category: String,
    pub execution_role: String,
    pub execution_phase: String,
    pub composition_supported: bool,
    /// Audited script grammar from the catalog's `mcp_v1_*` views (web
    /// ADR-0012). `None` means the catalog predates the contract and the
    /// built-in profiles apply.
    #[serde(skip)]
    #[schemars(skip)]
    pub audited_grammar: Option<AuditedGrammar>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditedGrammar {
    /// "raw", "named", or "" when this function has not been audited.
    pub encoding: String,
    /// "line" (lines and bundles) or "bundle" (INI bundles only).
    pub scope: String,
    pub script_keys: Vec<ScriptKeyAudit>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScriptKeyAudit {
    pub criterion: bool,
    pub name: String,
    /// "line" or "bundle".
    pub scope: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Snapshot {
    pub functions: Vec<Function>,
    pub parameter_definitions: Vec<Definition>,
    pub criteria_definitions: Vec<Definition>,
    pub parameter_links: Vec<Link>,
    pub criteria_links: Vec<Link>,
    pub examples: Vec<Example>,
    /// Exact per-Function definitions from the web catalog's `mcp_v2_*` contract.
    /// They are serialized into the catalog content hash because they affect composition,
    /// but public definition responses still use the legacy definition shape.
    pub owned_parameter_definitions: Vec<OwnedDefinition>,
    pub owned_criteria_definitions: Vec<OwnedDefinition>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct OwnedDefinition {
    pub function_source: String,
    pub function_interface: String,
    pub function_name: String,
    pub definition: Definition,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema)]
#[serde(default)]
pub struct Definition {
    pub name: String,
    pub device_name: String,
    pub description: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub unit: String,
    pub default_value: Option<String>,
    pub allowed_values: String,
    pub cardinality: String,
    pub value_pattern: String,
    pub required: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Link {
    pub name: String,
    pub function_source: String,
    pub function_name: String,
    pub device_name: String,
    pub position: Option<i64>,
    pub required: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema)]
#[serde(default)]
pub struct Example {
    pub function_source: String,
    pub device_name: String,
    pub function_name: String,
    pub script: String,
    pub meaning: String,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Field {
    pub name: String,
    pub device_name: String,
    pub position: Option<i64>,
    pub required: bool,
    pub definition: Option<Definition>,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct FunctionSchema {
    pub function: Function,
    pub device_scope: String,
    pub parameters: Vec<Field>,
    pub criteria: Vec<Field>,
    pub examples: Vec<Example>,
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum Value {
    Single(String),
    Multiple(Vec<String>),
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum CriteriaInput {
    Raw(String),
    Named(BTreeMap<String, Value>),
}

impl Default for CriteriaInput {
    fn default() -> Self {
        Self::Named(BTreeMap::new())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ComposeRequest {
    pub device: String,
    pub function: String,
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    #[schemars(skip)]
    pub device_scope: Option<String>,
    #[serde(default)]
    pub params: BTreeMap<String, Value>,
    #[serde(default)]
    pub criteria: CriteriaInput,
    /// Whole-section `*V:Section#` references emitted before named parameters.
    /// Line tools cannot read the section, so its keys are unchecked.
    #[serde(default)]
    pub param_sections: Vec<String>,
    /// Whole-section `*V:Section#` references emitted before named criteria.
    #[serde(default)]
    pub criteria_sections: Vec<String>,
    pub timeout: u64,
    #[serde(default)]
    pub pass_path: Option<String>,
    #[serde(default)]
    pub fail_path: Option<String>,
    #[serde(default)]
    pub error_code: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Warning,
    Error,
    Incomplete,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Diagnostic {
    pub field: String,
    pub code: String,
    pub message: String,
    pub severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggested_tool: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggested_action: Option<String>,
}

impl Diagnostic {
    pub(crate) fn expected(mut self, expected: impl Into<String>) -> Self {
        self.expected = Some(expected.into());
        self
    }

    pub(crate) fn actual(mut self, actual: impl Into<String>) -> Self {
        self.actual = Some(actual.into());
        self
    }

    pub(crate) fn suggested_tool(mut self, tool: impl Into<String>) -> Self {
        self.suggested_tool = Some(tool.into());
        self
    }

    pub(crate) fn suggested_action(mut self, action: impl Into<String>) -> Self {
        self.suggested_action = Some(action.into());
        self
    }
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ComposeResult {
    pub line: String,
    pub warnings: Vec<Diagnostic>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ValidationStatus {
    Valid,
    Invalid,
    Incomplete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DispatchKind {
    CatalogFunction,
    MacroInvocation,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ValidationReport {
    pub line: String,
    pub effective_line: String,
    pub input_context: crate::ScriptInputContext,
    pub dispatch_kind: DispatchKind,
    pub status: ValidationStatus,
    pub segments: Vec<String>,
    pub diagnostics: Vec<Diagnostic>,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub parsed: Option<crate::discovery::ParsedLineFields>,
}
