mod autofix;
pub mod bundle;
pub mod devices;
pub mod discovery;
mod grammar;
mod macro_dispatch;
#[cfg(feature = "mcp")]
pub mod mcp;
pub mod model;
#[cfg(feature = "database")]
pub mod postgres;
mod script_input;
#[cfg(feature = "legacy-sqlite")]
pub mod sqlite;
pub mod troubleshooting;

pub use macro_dispatch::MacroInvocation;
pub use script_input::{Extraction, InputKind, ScriptInputContext};

use std::collections::{BTreeMap, HashMap};
use std::num::IntErrorKind;

use model::{
    ComposeRequest, ComposeResult, CriteriaInput, Definition, Diagnostic, Field, Function,
    FunctionSchema, Link, OwnedDefinition, Severity, Snapshot, ValidationReport, ValidationStatus,
};
pub(crate) use script_checker::parser::common::is_comment as is_commented_line;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("unknown device: {device}")]
    UnknownDevice {
        device: String,
        candidates: Vec<String>,
    },
    /// `candidates` lists close Script devices when the device itself is unknown.
    #[error("unknown function: {name}")]
    UnknownFunction {
        name: String,
        candidates: Vec<String>,
    },
    #[error("invalid {field}: {message}")]
    InvalidInput { field: String, message: String },
    #[error("ambiguous function: {0}")]
    AmbiguousFunction(String),
    #[error("unsupported grammar: {0}")]
    UnsupportedGrammar(String),
    #[error("knowledge database: {0}")]
    Knowledge(String),
    #[error("script validation failed")]
    Validation(Vec<Diagnostic>),
    #[error("this catalog does not expose troubleshooting guides to this server")]
    TroubleshootingUnavailable,
    #[error("this catalog's troubleshooting views carry no project assignments")]
    TroubleshootingProjectsUnavailable,
    #[error("unknown troubleshooting guide: {id}")]
    UnknownTroubleshootingGuide { id: i64 },
    #[error("catalog file: {0}")]
    Io(#[from] std::io::Error),
    #[cfg(feature = "database")]
    #[error("knowledge database: {0}")]
    Database(#[from] ::postgres::Error),
    #[cfg(feature = "legacy-sqlite")]
    #[error("legacy knowledge database: {0}")]
    LegacyDatabase(#[from] rusqlite::Error),
}

impl Error {
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnknownDevice { .. } => "unknown_device",
            Self::UnknownFunction { .. } => "unknown_function",
            Self::InvalidInput { .. } => "invalid_input",
            Self::AmbiguousFunction(_) => "ambiguous_function",
            Self::UnsupportedGrammar(_) => "unsupported_grammar",
            Self::Knowledge(_) => "knowledge_error",
            Self::Validation(_) => "validation_failed",
            Self::TroubleshootingUnavailable => "troubleshooting_unavailable",
            Self::TroubleshootingProjectsUnavailable => "troubleshooting_projects_unavailable",
            Self::UnknownTroubleshootingGuide { .. } => "unknown_troubleshooting_guide",
            Self::Io(_) => "file_error",
            #[cfg(feature = "database")]
            Self::Database(_) => "database_error",
            #[cfg(feature = "legacy-sqlite")]
            Self::LegacyDatabase(_) => "database_error",
        }
    }

    /// Script devices suggested by `unknown_device` and `unknown_function` errors.
    pub fn candidates(&self) -> &[String] {
        match self {
            Self::UnknownDevice { candidates, .. } | Self::UnknownFunction { candidates, .. } => {
                candidates
            }
            _ => &[],
        }
    }

    /// Fills empty suggestions; errors that already carry suggestions keep them.
    pub(crate) fn with_candidates(mut self, suggested: Vec<String>) -> Self {
        if let Self::UnknownDevice { candidates, .. } | Self::UnknownFunction { candidates, .. } =
            &mut self
            && candidates.is_empty()
        {
            *candidates = suggested;
        }
        self
    }
}

pub type Result<Value> = std::result::Result<Value, Error>;

pub trait Catalog: Send + Sync {
    fn snapshot(&self) -> Result<Snapshot>;

    /// A full snapshot that may omit Examples, for operations that never return them.
    fn snapshot_without_examples(&self) -> Result<Snapshot> {
        self.snapshot()
    }

    /// A snapshot holding the rows needed by `Engine::list_functions(Some(device))`.
    /// May omit Examples.
    fn device_snapshot(&self, _device: &str) -> Result<Snapshot> {
        self.snapshot()
    }

    fn function_directory(
        &self,
        device: &str,
        limit: Option<u32>,
    ) -> Result<discovery::FunctionDirectory> {
        let (source, interface) = device_target(device)?;
        let rows = self
            .device_snapshot(device)?
            .functions
            .into_iter()
            .filter(|function| {
                function.source == source && function.interface.eq_ignore_ascii_case(interface)
            })
            .map(|function| {
                (
                    function.interface,
                    discovery::FunctionDirectoryEntry {
                        id: None,
                        function_name: function.name,
                        function_description: function.description,
                    },
                )
            })
            .collect();
        discovery::FunctionDirectory::from_rows(device, source, rows, limit)
    }

    fn device_metadata(&self) -> Result<Vec<discovery::DeviceMetadata>> {
        Ok(Vec::new())
    }

    /// Like `device_snapshot`, for operations that also read Examples.
    fn device_snapshot_with_examples(&self, _device: &str) -> Result<Snapshot> {
        self.snapshot()
    }

    /// A snapshot holding at least every row `Engine::get_function(device, name, _)` reads.
    fn function_snapshot(&self, _device: &str, _name: &str) -> Result<Snapshot> {
        self.snapshot()
    }

    /// Like `function_snapshot`, but may omit Examples.
    fn function_snapshot_without_examples(&self, device: &str, name: &str) -> Result<Snapshot> {
        self.function_snapshot(device, name)
    }

    /// Every Troubleshooting guide with its steps and facet labels.
    fn troubleshooting(&self) -> Result<troubleshooting::Library> {
        Err(Error::TroubleshootingUnavailable)
    }

    /// Distinct `(source, interface)` pairs, read only after a scoped lookup misses.
    fn interfaces(&self) -> Result<Vec<(String, String)>> {
        Ok(devices::interfaces(
            &self.snapshot_without_examples()?.functions,
        ))
    }
}

pub struct Engine {
    snapshot: Snapshot,
    index: CatalogIndex,
    interfaces: Option<Vec<(String, String)>>,
}

/// Links grouped by function and definitions grouped by name, built once per
/// snapshot so schema resolution does not rescan the catalog per Function.
struct CatalogIndex {
    parameter_links: HashMap<(String, String), Vec<usize>>,
    criteria_links: HashMap<(String, String), Vec<usize>>,
    parameter_definitions: HashMap<String, Vec<usize>>,
    criteria_definitions: HashMap<String, Vec<usize>>,
    owned_parameter_definitions: HashMap<(String, String, String, String), Vec<usize>>,
    owned_criteria_definitions: HashMap<(String, String, String, String), Vec<usize>>,
}

impl CatalogIndex {
    fn new(snapshot: &Snapshot) -> Self {
        let links = |links: &[Link]| {
            let mut index: HashMap<(String, String), Vec<usize>> = HashMap::new();
            for (position, link) in links.iter().enumerate() {
                index
                    .entry((link.function_source.clone(), link.function_name.clone()))
                    .or_default()
                    .push(position);
            }
            index
        };
        let definitions = |definitions: &[Definition]| {
            let mut index: HashMap<String, Vec<usize>> = HashMap::new();
            for (position, definition) in definitions.iter().enumerate() {
                index
                    .entry(definition.name.clone())
                    .or_default()
                    .push(position);
            }
            index
        };
        let owned_definitions = |owned: &[OwnedDefinition]| {
            let mut index: HashMap<(String, String, String, String), Vec<usize>> = HashMap::new();
            for (position, row) in owned.iter().enumerate() {
                index
                    .entry((
                        row.function_source.clone(),
                        row.function_interface.clone(),
                        row.function_name.clone(),
                        row.definition.name.clone(),
                    ))
                    .or_default()
                    .push(position);
            }
            index
        };
        Self {
            parameter_links: links(&snapshot.parameter_links),
            criteria_links: links(&snapshot.criteria_links),
            parameter_definitions: definitions(&snapshot.parameter_definitions),
            criteria_definitions: definitions(&snapshot.criteria_definitions),
            owned_parameter_definitions: owned_definitions(&snapshot.owned_parameter_definitions),
            owned_criteria_definitions: owned_definitions(&snapshot.owned_criteria_definitions),
        }
    }
}

impl Engine {
    pub fn new(snapshot: Snapshot) -> Self {
        let index = CatalogIndex::new(&snapshot);
        Self {
            snapshot,
            index,
            interfaces: None,
        }
    }

    /// An Engine over a scoped snapshot whose `(source, interface)` pairs come from
    /// the catalog read, so device resolution and suggestions see the same devices
    /// a full snapshot would expose.
    pub fn with_interfaces(snapshot: Snapshot, interfaces: Vec<(String, String)>) -> Self {
        let mut engine = Self::new(snapshot);
        engine.interfaces = Some(interfaces);
        engine
    }

    pub fn compose_line(&self, request: ComposeRequest) -> Result<ComposeResult> {
        let schema = self.get_function(
            &request.device,
            &request.function,
            request.device_scope.as_deref(),
        )?;
        grammar::compose(&schema, &request, false)
    }

    pub fn validate_line(
        &self,
        line: &str,
        device_scope: Option<&str>,
    ) -> Result<ValidationReport> {
        let context = script_input::classify_input(line);
        let original_line = line;
        let effective_line = context.effective_line.clone();
        let line = effective_line.as_str();
        let segments: Vec<&str> = line.split('|').collect();
        let mut diagnostics = Vec::new();
        if context.extraction == Extraction::None {
            diagnostics.push(grammar::diagnostic(
                "line",
                "input_not_script",
                "input is neither a Script line nor one unambiguous quoted INI Script assignment",
                Severity::Error,
            ));
            return Ok(validation_report(
                original_line,
                context,
                &effective_line,
                diagnostics,
            ));
        }
        if !matches!(
            context.kind,
            InputKind::ScriptLine | InputKind::CommentedLine
        ) {
            diagnostics.push(
                grammar::diagnostic(
                    "line",
                    "wrapped_input",
                    "recognized input wrapper; validate_ini_bundle for complete section, flow, and reference checks",
                    Severity::Incomplete,
                )
                .suggested_tool("validate_ini_bundle")
                .suggested_action(
                    "Supply the referenced INI files with the extracted Script line as source context.",
                ),
            );
        }
        if is_commented_line(line) {
            diagnostics.push(grammar::diagnostic(
                "line",
                "commented_line",
                "line is commented out with ';' or '//' and the tester skips it; remove the comment prefix to validate the row",
                Severity::Error,
            ));
            return Ok(validation_report(
                original_line,
                context,
                &effective_line,
                diagnostics,
            ));
        }
        if line.contains(['\r', '\n'])
            || (context.kind == InputKind::ScriptLine && original_line.contains(['\r', '\n']))
        {
            diagnostics.push(grammar::diagnostic(
                "line",
                "reserved_character",
                "a line must not contain line breaks",
                Severity::Error,
            ));
        }
        if !is_supported_line_width(segments.len()) {
            diagnostics.push(grammar::diagnostic(
                "line",
                "field_count",
                "expected 7 or 8 pipe-delimited fields: device|function|params|criteria|timeout|pass|fail[|error_code]",
                Severity::Error,
            ));
            return Ok(validation_report(
                original_line,
                context,
                &effective_line,
                diagnostics,
            ));
        }
        let (timeout, timeout_overflowed) = if segments[4].bytes().all(|byte| byte.is_ascii_digit())
        {
            match segments[4].parse::<u64>() {
                Ok(timeout) => (timeout, false),
                Err(error) => (0, *error.kind() == IntErrorKind::PosOverflow),
            }
        } else {
            (0, false)
        };
        let mut request = ComposeRequest {
            device: segments[0].to_string(),
            function: segments[1].to_string(),
            device_scope: device_scope.map(str::to_string),
            params: BTreeMap::new(),
            criteria: CriteriaInput::default(),
            param_sections: Vec::new(),
            criteria_sections: Vec::new(),
            timeout,
            pass_path: segments.get(5).map(ToString::to_string),
            fail_path: segments.get(6).map(ToString::to_string),
            error_code: segments.get(7).map(ToString::to_string),
        };
        if macro_dispatch::is_dynamic_macro(line) {
            diagnostics.extend(macro_dispatch::validate_macro_dispatch(line, &context));
            return Ok(validation_report(
                original_line,
                context,
                &effective_line,
                diagnostics,
            ));
        }
        let schema = match self.get_function(segments[0], segments[1], device_scope) {
            Ok(schema) => schema,
            Err(error) => {
                let function = self
                    .resolve_function(&request.device, &request.function)
                    .ok();
                diagnostics.extend(grammar::fixed_issues(
                    &request,
                    function.and_then(|function| function.convention),
                    timeout_overflowed,
                ));
                if function.and_then(grammar::profile) == Some(grammar::Encoding::Named) {
                    grammar::parse_fields(
                        &grammar::split_section_references(segments[2]).0,
                        &[],
                        grammar::Encoding::Named,
                        false,
                        &mut diagnostics,
                    );
                    if segments[3] != grammar::NULL_CRITERION && !segments[3].is_empty() {
                        grammar::parse_fields(
                            &grammar::split_section_references(segments[3]).0,
                            &[],
                            grammar::Encoding::Named,
                            true,
                            &mut diagnostics,
                        );
                    }
                }
                let (code, severity) = match &error {
                    Error::Knowledge(_) | Error::UnsupportedGrammar(_) => {
                        ("unresolved_schema", Severity::Incomplete)
                    }
                    Error::AmbiguousFunction(_) => ("ambiguous_function", Severity::Error),
                    Error::UnknownFunction { .. } => ("unknown_function", Severity::Error),
                    _ => ("invalid_input", Severity::Error),
                };
                let field = match &error {
                    Error::InvalidInput { field, .. } => field.as_str(),
                    _ => "function",
                };
                diagnostics.push(grammar::diagnostic(
                    field,
                    code,
                    error.to_string(),
                    severity,
                ));
                return Ok(validation_report(
                    original_line,
                    context,
                    &effective_line,
                    diagnostics,
                ));
            }
        };
        if let Some(encoding) = grammar::profile(&schema.function) {
            let named = encoding == grammar::Encoding::Named;
            let (parameters, param_sections) = if named {
                grammar::split_section_references(segments[2])
            } else {
                (segments[2].to_string(), Vec::new())
            };
            request.param_sections = param_sections;
            request.params = grammar::parse_fields(
                &parameters,
                &schema.parameters,
                encoding,
                false,
                &mut diagnostics,
            );
            request.criteria = if segments[3] == grammar::NULL_CRITERION || segments[3].is_empty() {
                CriteriaInput::default()
            } else if !named && schema.criteria.is_empty() {
                CriteriaInput::Raw(segments[3].to_string())
            } else {
                let (criteria, criteria_sections) = if named {
                    grammar::split_section_references(segments[3])
                } else {
                    (segments[3].to_string(), Vec::new())
                };
                request.criteria_sections = criteria_sections;
                CriteriaInput::Named(grammar::parse_fields(
                    &criteria,
                    &schema.criteria,
                    encoding,
                    true,
                    &mut diagnostics,
                ))
            };
        }
        match grammar::compose(&schema, &request, timeout_overflowed) {
            Ok(result) => diagnostics.extend(result.warnings),
            Err(Error::Validation(issues)) => diagnostics.extend(issues),
            Err(error) => diagnostics.push(grammar::diagnostic(
                "line",
                "unsupported_grammar",
                error.to_string(),
                Severity::Incomplete,
            )),
        }
        if diagnostics
            .iter()
            .any(|issue| issue.code == "required_from_section")
        {
            diagnostics.push(grammar::diagnostic(
                "line",
                "section_reference_unresolved",
                "required values are expected from a referenced section that line tools cannot read; validate the bundle to check them",
                Severity::Incomplete,
            ));
        }
        Ok(validation_report(
            original_line,
            context,
            &effective_line,
            diagnostics,
        ))
    }

    pub fn get_function(
        &self,
        device: &str,
        name: &str,
        device_scope: Option<&str>,
    ) -> Result<FunctionSchema> {
        let function = self.resolve_function(device, name)?;
        self.function_schema(function, device_scope)
    }

    fn function_schema(
        &self,
        function: &Function,
        device_scope: Option<&str>,
    ) -> Result<FunctionSchema> {
        let mut schema = self.linked_schema(function, device_scope)?;
        schema.examples = self.function_examples(function, &schema.device_scope);
        schema.diagnostics = grammar::support_issues(&schema);
        schema.function.composition_supported = schema.diagnostics.is_empty();
        Ok(schema)
    }

    fn function_examples(&self, function: &Function, scope: &str) -> Vec<model::Example> {
        self.snapshot
            .examples
            .iter()
            .filter(|example| {
                if !example
                    .function_source
                    .eq_ignore_ascii_case(&function.source)
                    || !example.function_name.eq_ignore_ascii_case(&function.name)
                {
                    return false;
                }
                if !example.device_name.is_empty()
                    && !example.device_name.eq_ignore_ascii_case(scope)
                    && !example
                        .device_name
                        .eq_ignore_ascii_case(&function.interface)
                {
                    return false;
                }
                let mut segments = example.script.split('|');
                let (Some(device), Some(name)) = (segments.next(), segments.next()) else {
                    return false;
                };
                self.resolve_function(device, name)
                    .is_ok_and(|resolved| std::ptr::eq(resolved, function))
            })
            .cloned()
            .collect()
    }

    fn linked_schema(
        &self,
        function: &Function,
        device_scope: Option<&str>,
    ) -> Result<FunctionSchema> {
        let scope = resolve_device_scope(function, device_scope)?;
        let parameters = select_fields(
            &self.snapshot.parameter_links,
            &self.index.parameter_links,
            DefinitionSources {
                shared: &self.snapshot.parameter_definitions,
                shared_index: &self.index.parameter_definitions,
                owned: &self.snapshot.owned_parameter_definitions,
                owned_index: &self.index.owned_parameter_definitions,
            },
            function,
            &scope,
        )?;
        let criteria = self.linked_criteria(function, &scope)?;
        Ok(FunctionSchema {
            function: function.clone(),
            device_scope: scope,
            parameters,
            criteria,
            examples: Vec::new(),
            diagnostics: Vec::new(),
        })
    }

    fn linked_criteria(&self, function: &Function, scope: &str) -> Result<Vec<Field>> {
        select_fields(
            &self.snapshot.criteria_links,
            &self.index.criteria_links,
            DefinitionSources {
                shared: &self.snapshot.criteria_definitions,
                shared_index: &self.index.criteria_definitions,
                owned: &self.snapshot.owned_criteria_definitions,
                owned_index: &self.index.owned_criteria_definitions,
            },
            function,
            scope,
        )
    }

    fn resolve_function(&self, device: &str, name: &str) -> Result<&Function> {
        let (source, interface) = device_target(device)?;
        let mut matches = self.snapshot.functions.iter().filter(|function| {
            function.source == source
                && function.interface.eq_ignore_ascii_case(interface)
                && function.name.eq_ignore_ascii_case(name)
        });
        let function = matches.next().ok_or_else(|| {
            let interfaces = self.interfaces();
            Error::UnknownFunction {
                name: format!("{device}/{name}"),
                candidates: if devices::is_known(device, &interfaces) {
                    Vec::new()
                } else {
                    devices::candidates(device, &interfaces)
                },
            }
        })?;
        if matches.next().is_some() {
            return Err(Error::AmbiguousFunction(format!("{device}/{name}")));
        }
        Ok(function)
    }

    /// Resolves a Script device, accepting an unambiguous Interface name as an alias (ADR-0009).
    pub fn resolve_device(&self, device: &str) -> Result<devices::DeviceMatch> {
        devices::resolve(device, &self.interfaces())
    }

    fn interfaces(&self) -> Vec<(String, String)> {
        self.interfaces
            .clone()
            .unwrap_or_else(|| devices::interfaces(&self.snapshot.functions))
    }

    pub fn list_functions(&self, device: Option<&str>) -> Result<Vec<Function>> {
        let mut functions = self.unscored_functions(device)?;
        self.mark_composition_supported(&mut functions);
        Ok(functions)
    }

    /// Sorted Functions for `device` (an unknown device errors) before
    /// `composition_supported` is resolved, so callers can page before scoring.
    pub(crate) fn unscored_functions(&self, device: Option<&str>) -> Result<Vec<Function>> {
        let target = device.map(device_target).transpose()?;
        let mut functions: Vec<_> = self
            .snapshot
            .functions
            .iter()
            .filter(|function| {
                target.is_none_or(|(source, interface)| {
                    function.source == source && function.interface.eq_ignore_ascii_case(interface)
                })
            })
            .cloned()
            .collect();
        if let Some(device) = device
            && functions.is_empty()
        {
            return Err(devices::unknown_device(device, &self.interfaces()));
        }
        functions.sort_by(|left, right| {
            (&left.source, &left.interface, &left.name).cmp(&(
                &right.source,
                &right.interface,
                &right.name,
            ))
        });
        Ok(functions)
    }

    /// Sets `composition_supported` on every Function, resolving each linked schema once.
    pub(crate) fn mark_composition_supported(&self, functions: &mut [Function]) {
        let mut lookup = HashMap::with_capacity(self.snapshot.functions.len());
        for function in &self.snapshot.functions {
            lookup
                .entry(function_lookup_key(
                    &function.source,
                    &function.interface,
                    &function.name,
                ))
                .and_modify(|unique| *unique = None)
                .or_insert(Some(function));
        }
        let mut syntax = grammar::LineSyntaxCache::default();
        for function in functions {
            let device = if function.source == "DLL" {
                format!("DLL{}", function.interface)
            } else {
                function.interface.clone()
            };
            function.composition_supported = device_target(&device)
                .ok()
                .and_then(|(source, interface)| {
                    lookup
                        .get(&function_lookup_key(source, interface, &function.name))
                        .copied()
                        .flatten()
                })
                .filter(|resolved| grammar::profile(resolved).is_some())
                .and_then(|resolved| self.linked_schema(resolved, None).ok())
                .is_some_and(|schema| syntax.support_issues(&schema).is_empty());
        }
    }
}

fn resolve_device_scope(function: &Function, device_scope: Option<&str>) -> Result<String> {
    let scope = device_scope
        .unwrap_or(&function.interface)
        .to_ascii_uppercase();
    check_device_scope(&scope)?;
    Ok(scope)
}

fn check_device_scope(scope: &str) -> Result<()> {
    if scope.is_empty() || scope.trim() != scope || scope.contains(['|', '\r', '\n']) {
        return Err(Error::InvalidInput {
            field: "device_scope".into(),
            message:
                "scope must not be empty or contain surrounding whitespace, pipes, or line breaks"
                    .into(),
        });
    }
    Ok(())
}

fn function_lookup_key<'a>(
    source: &'a str,
    interface: &str,
    name: &str,
) -> (&'a str, String, String) {
    (
        source,
        interface.to_ascii_uppercase(),
        name.to_ascii_uppercase(),
    )
}

pub(crate) fn device_target(device: &str) -> Result<(&str, &str)> {
    if device.is_empty() || device.trim() != device || device.contains(['|', '\r', '\n']) {
        return Err(Error::InvalidInput {
            field: "device".into(),
            message: "expected a nonempty script device without surrounding whitespace or pipes"
                .into(),
        });
    }
    let (source, target) = match device.get(..3) {
        Some(prefix) if prefix.eq_ignore_ascii_case("dll") => ("DLL", &device[3..]),
        _ => ("BUILT-IN", device),
    };
    let interface = if let Some((interface, mode)) = target.split_once('#') {
        if source != "DLL" || !matches!(mode, "QUICK" | "PROXY") {
            return Err(Error::InvalidInput {
                field: "device".into(),
                message: "only DLL #QUICK and #PROXY mode suffixes are supported".into(),
            });
        }
        interface
    } else {
        target
    };
    if interface.is_empty() {
        return Err(Error::InvalidInput {
            field: "device".into(),
            message: "interface is missing".into(),
        });
    }
    Ok((source, interface))
}

struct DefinitionSources<'a> {
    shared: &'a [Definition],
    shared_index: &'a HashMap<String, Vec<usize>>,
    owned: &'a [OwnedDefinition],
    owned_index: &'a HashMap<(String, String, String, String), Vec<usize>>,
}

fn select_fields(
    links: &[Link],
    link_index: &HashMap<(String, String), Vec<usize>>,
    definitions: DefinitionSources<'_>,
    function: &Function,
    scope: &str,
) -> Result<Vec<Field>> {
    let key = (function.source.clone(), function.name.clone());
    let applicable: Vec<_> = link_index
        .get(&key)
        .into_iter()
        .flatten()
        .map(|&position| &links[position])
        .filter(|link| link.device_name.is_empty() || link.device_name.eq_ignore_ascii_case(scope))
        .collect();
    let mut selected = BTreeMap::new();
    for link in applicable
        .iter()
        .filter(|link| link.device_name.is_empty())
        .chain(
            applicable
                .iter()
                .filter(|link| !link.device_name.is_empty()),
        )
    {
        if let Some(previous) = selected.insert(link.name.as_str(), *link)
            && previous.device_name.eq_ignore_ascii_case(&link.device_name)
        {
            return Err(Error::Knowledge(format!(
                "duplicate link for {}",
                link.name
            )));
        }
    }
    let mut fields = Vec::new();
    for link in selected.into_values() {
        let owned_key = (
            function.source.clone(),
            function.interface.clone(),
            function.name.clone(),
            link.name.clone(),
        );
        let owned: Vec<_> = if link.device_name.eq_ignore_ascii_case(&function.interface) {
            definitions
                .owned_index
                .get(&owned_key)
                .into_iter()
                .flatten()
                .map(|&position| &definitions.owned[position].definition)
                .collect()
        } else {
            Vec::new()
        };
        let named: Vec<_> = definitions
            .shared_index
            .get(&link.name)
            .into_iter()
            .flatten()
            .map(|&position| &definitions.shared[position])
            .collect();
        let legacy_exact: Vec<_> = named
            .iter()
            .copied()
            .filter(|definition| {
                definition
                    .device_name
                    .eq_ignore_ascii_case(&link.device_name)
            })
            .collect();
        let candidates: Vec<&Definition> = if !owned.is_empty() {
            owned
        } else if legacy_exact.is_empty() {
            named
                .into_iter()
                .filter(|definition| definition.device_name.is_empty())
                .collect()
        } else {
            legacy_exact
        };
        if candidates.len() > 1 {
            return Err(Error::Knowledge(format!(
                "ambiguous definition for {}",
                link.name
            )));
        }
        fields.push(Field {
            name: link.name.clone(),
            device_name: link.device_name.clone(),
            position: link.position,
            required: link.required,
            definition: candidates.first().map(|definition| (*definition).clone()),
        });
    }
    fields.sort_by(|left, right| {
        (left.position.is_none(), left.position, &left.name).cmp(&(
            right.position.is_none(),
            right.position,
            &right.name,
        ))
    });
    Ok(fields)
}

pub(crate) fn is_supported_line_width(field_count: usize) -> bool {
    matches!(field_count, 7 | 8)
}

fn validation_report(
    original_line: &str,
    input_context: ScriptInputContext,
    effective_line: &str,
    diagnostics: Vec<Diagnostic>,
) -> ValidationReport {
    let status = if diagnostics
        .iter()
        .any(|issue| issue.severity == Severity::Error)
    {
        ValidationStatus::Invalid
    } else if diagnostics
        .iter()
        .any(|issue| issue.severity == Severity::Incomplete)
    {
        ValidationStatus::Incomplete
    } else {
        ValidationStatus::Valid
    };
    let segments = if input_context.kind == InputKind::ScriptLine {
        original_line.split('|').map(str::to_string).collect()
    } else {
        effective_line.split('|').map(str::to_string).collect()
    };
    ValidationReport {
        line: original_line.into(),
        effective_line: effective_line.into(),
        dispatch_kind: macro_dispatch::dispatch_kind(effective_line),
        input_context,
        status,
        segments,
        diagnostics,
        parsed: None,
    }
}
