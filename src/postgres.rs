use std::{
    collections::BTreeMap,
    env, fs,
    ops::{Deref, DerefMut},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use native_tls::{Certificate, Protocol, TlsConnector};
use postgres::{
    Client, Config, IsolationLevel, NoTls, Row, Transaction, config::SslMode, types::ToSql,
};
use postgres_native_tls::MakeTlsConnector;
use url::Url;

use crate::{
    Catalog, Error, Result,
    discovery::{FunctionDirectory, FunctionDirectoryEntry},
    model::{
        AuditedGrammar, Definition, Example, Function, Link, OwnedDefinition, ScriptKeyAudit,
        Snapshot,
    },
    troubleshooting::{Contract, Guide, Label, Library, Step},
};

#[derive(Clone)]
pub struct PostgresCatalog {
    config: Config,
    tls: Option<TlsConnector>,
    idle: Arc<Idle>,
}

/// Idle connections kept for the next read. A burst may open more; the surplus is closed.
const MAX_IDLE_CONNECTIONS: usize = 4;

#[derive(Default)]
struct Idle(Mutex<Vec<Client>>);

impl Idle {
    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Client>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Idle {
    fn drop(&mut self) {
        close(std::mem::take(&mut *self.lock()));
    }
}

/// Closing a `Client` blocks on its own runtime: that panics on a thread driving async tasks,
/// and waits on a peer that has stopped answering. Neither may hold up the caller.
fn close(clients: Vec<Client>) {
    if !clients.is_empty() {
        std::thread::spawn(move || drop(clients));
    }
}

/// A connection that returns to its catalog's idle set when dropped.
struct Pooled<'a> {
    client: Option<Client>,
    idle: &'a Idle,
}

impl Deref for Pooled<'_> {
    type Target = Client;

    fn deref(&self) -> &Client {
        // `client` is `Some` until `drop`.
        self.client.as_ref().unwrap_or_else(|| unreachable!())
    }
}

impl DerefMut for Pooled<'_> {
    fn deref_mut(&mut self) -> &mut Client {
        self.client.as_mut().unwrap_or_else(|| unreachable!())
    }
}

impl Drop for Pooled<'_> {
    fn drop(&mut self) {
        let Some(client) = self.client.take() else {
            return;
        };
        let mut idle = self.idle.lock();
        if !client.is_closed() && idle.len() < MAX_IDLE_CONNECTIONS {
            idle.push(client);
        } else {
            drop(idle);
            close(vec![client]);
        }
    }
}

impl PostgresCatalog {
    pub fn new(dsn: &str) -> Result<Self> {
        let invalid = || Error::InvalidInput {
            field: "DATABASE_URL".into(),
            message: "expected a PostgreSQL URL with sslmode=verify-full, require, or disable"
                .into(),
        };
        let mut connection_url = Url::parse(dsn).map_err(|_| invalid())?;
        if !matches!(connection_url.scheme(), "postgres" | "postgresql") {
            return Err(invalid());
        }
        let mut mode = "verify-full".to_string();
        let mut root = env::var("PGSSLROOTCERT").ok();
        let mut options = Vec::new();
        for (key, value) in connection_url.query_pairs() {
            match key.as_ref() {
                "sslmode" => mode = value.into_owned(),
                "sslrootcert" => root = Some(value.into_owned()),
                _ => options.push((key.into_owned(), value.into_owned())),
            }
        }
        if !matches!(mode.as_str(), "verify-full" | "require" | "disable") {
            return Err(invalid());
        }
        connection_url
            .query_pairs_mut()
            .clear()
            .extend_pairs(options);
        let mut config: Config = connection_url.as_str().parse().map_err(|_| invalid())?;
        if config.get_password().is_none()
            && let Ok(password) = env::var("PGPASSWORD")
        {
            config.password(password);
        }
        config
            .application_name("script-audit-mcp")
            .connect_timeout(Duration::from_secs(10));
        let tls = if mode == "disable" {
            config.ssl_mode(SslMode::Disable);
            None
        } else {
            config.ssl_mode(SslMode::Require);
            let mut builder = TlsConnector::builder();
            builder.min_protocol_version(Some(Protocol::Tlsv12));
            if let Some(path) = root.filter(|path| !path.is_empty()) {
                let certificate = Certificate::from_pem(&fs::read(path)?)
                    .map_err(|error| Error::Knowledge(error.to_string()))?;
                builder.add_root_certificate(certificate);
            }
            Some(
                builder
                    .build()
                    .map_err(|error| Error::Knowledge(error.to_string()))?,
            )
        };
        Ok(Self {
            config,
            tls,
            idle: Arc::default(),
        })
    }

    fn connect(&self) -> Result<Client> {
        match &self.tls {
            Some(tls) => Ok(self.config.connect(MakeTlsConnector::new(tls.clone()))?),
            None => Ok(self.config.connect(NoTls)?),
        }
    }

    /// An idle connection that still answers, else a new one. Every read runs in its own
    /// read-only transaction, so a reused session carries nothing over from the previous read.
    fn checkout(&self) -> Result<Pooled<'_>> {
        let client = loop {
            let candidate = self.idle.lock().pop();
            match candidate {
                Some(mut client) => {
                    if client.is_valid(Duration::from_secs(2)).is_ok() {
                        break client;
                    }
                    close(vec![client]);
                }
                None => break self.connect()?,
            }
        };
        Ok(Pooled {
            client: Some(client),
            idle: &self.idle,
        })
    }
}

fn read_device_metadata(
    transaction: &mut ::postgres::Transaction<'_>,
    source: Option<&str>,
    interface: Option<&str>,
) -> Result<Vec<crate::discovery::DeviceMetadata>> {
    let readable: bool = transaction
        .query_one(
            "SELECT COALESCE(has_table_privilege(to_regclass('mcp_v1_device_metadata'), 'SELECT'), FALSE)",
            &[],
        )?
        .try_get(0)?;
    if !readable {
        return Ok(Vec::new());
    }
    let interface = interface.map(str::to_ascii_uppercase);
    rows(
        transaction,
        r#"SELECT (to_jsonb(metadata)->>'id')::bigint AS id, source, interface, description
           FROM mcp_v1_device_metadata AS metadata
           WHERE ($1::text IS NULL OR source = $1)
             AND ($2::text IS NULL OR upper(interface COLLATE "C") = $2)
           ORDER BY interface COLLATE "C""#,
        &[&source, &interface],
        |row| {
            Ok(crate::discovery::DeviceMetadata {
                id: row.try_get("id")?,
                source: row.try_get("source")?,
                interface: row.try_get("interface")?,
                description: row.try_get("description")?,
            })
        },
    )
}

impl Catalog for PostgresCatalog {
    fn snapshot(&self) -> Result<Snapshot> {
        self.read(SnapshotScope::Full, Examples::Read)
    }

    fn snapshot_without_examples(&self) -> Result<Snapshot> {
        self.read(SnapshotScope::Full, Examples::Skip)
    }

    fn device_snapshot(&self, device: &str) -> Result<Snapshot> {
        self.read_device(device, Examples::Skip)
    }

    fn function_directory(&self, device: &str, limit: Option<u32>) -> Result<FunctionDirectory> {
        let (source, interface) = crate::device_target(device)?;
        let mut connection = self.checkout()?;
        let (mut transaction, contract) = read_only(&mut connection)?;
        let prefix = if contract.mcp_v1 { "mcp_v1_" } else { "" };
        let entries = rows(
            &mut transaction,
            &format!(
                r#"SELECT id::bigint AS id, interface, name, description FROM {prefix}functions
                WHERE source = $1 AND upper(interface COLLATE "C") = $2"#
            ),
            &[&source, &interface.to_ascii_uppercase()],
            |row| {
                Ok((
                    row.try_get("interface")?,
                    FunctionDirectoryEntry {
                        id: row.try_get("id")?,
                        function_name: row.try_get("name")?,
                        function_description: row.try_get("description")?,
                    },
                ))
            },
        )?;
        let mut directory = FunctionDirectory::from_rows(device, source, entries, limit)?;
        if let Some(metadata) =
            read_device_metadata(&mut transaction, Some(source), Some(interface))?
                .into_iter()
                .next()
        {
            directory.device_id = metadata.id;
            directory.device_description = metadata.description;
        }
        transaction.commit()?;
        Ok(directory)
    }

    fn device_metadata(&self) -> Result<Vec<crate::discovery::DeviceMetadata>> {
        let mut connection = self.checkout()?;
        let (mut transaction, _) = read_only(&mut connection)?;
        let metadata = read_device_metadata(&mut transaction, None, None)?;
        transaction.commit()?;
        Ok(metadata)
    }

    fn device_snapshot_with_examples(&self, device: &str) -> Result<Snapshot> {
        self.read_device(device, Examples::Read)
    }

    fn function_snapshot(&self, device: &str, name: &str) -> Result<Snapshot> {
        self.read_function(device, name, Examples::Read)
    }

    fn function_snapshot_without_examples(&self, device: &str, name: &str) -> Result<Snapshot> {
        self.read_function(device, name, Examples::Skip)
    }

    fn interfaces(&self) -> Result<Vec<(String, String)>> {
        let mut connection = self.checkout()?;
        let (mut transaction, contract) = read_only(&mut connection)?;
        let prefix = if contract.mcp_v1 { "mcp_v1_" } else { "" };
        let interfaces = rows(
            &mut transaction,
            &format!(
                "SELECT DISTINCT source, interface FROM {prefix}functions ORDER BY source, interface"
            ),
            &[],
            |row| Ok((row.try_get("source")?, row.try_get("interface")?)),
        )?;
        transaction.commit()?;
        Ok(interfaces)
    }

    fn troubleshooting(&self) -> Result<Library> {
        let mut connection = self.checkout()?;
        let (mut transaction, _) = read_only(&mut connection)?;
        let readable = |transaction: &mut Transaction<'_>, views: &[&str]| -> Result<bool> {
            // `to_regclass` yields NULL for an absent view, which makes the privilege check NULL;
            // `bool_and` would skip that NULL and accept an incomplete set.
            Ok(transaction
                .query_one(
                    "SELECT COALESCE(bool_and(COALESCE(has_table_privilege(to_regclass(view), 'SELECT'), FALSE)), FALSE)
                     FROM unnest($1::text[]) AS view",
                    &[&views],
                )?
                .try_get(0)?)
        };
        let contract = if readable(
            &mut transaction,
            &[
                "mcp_v2_troubleshooting_guides",
                "mcp_v2_troubleshooting_steps",
                "mcp_v2_troubleshooting_categories",
                "mcp_v2_troubleshooting_projects",
            ],
        )? {
            Contract::V2
        } else if readable(
            &mut transaction,
            &[
                "mcp_v1_troubleshooting_guides",
                "mcp_v1_troubleshooting_steps",
            ],
        )? {
            Contract::V1
        } else {
            return Err(Error::TroubleshootingUnavailable);
        };
        let names = |row: &Row, column: &str| -> Result<Vec<String>> {
            let text: String = row.try_get(column)?;
            serde_json::from_str(&text).map_err(|error| {
                Error::Knowledge(format!("troubleshooting guide {column}: {error}"))
            })
        };
        let guides = match contract {
            Contract::V2 => rows(
                &mut transaction,
                "SELECT id::bigint AS id, title, description,
                        device_names::text AS device_names,
                        function_names::text AS function_names,
                        category_keys::text AS category_keys,
                        project_keys::text AS project_keys,
                        symptom, root_cause, final_solution, test_log_normal, test_log_debug,
                        notes, helpful_count::bigint AS helpful_count,
                        not_helpful_count::bigint AS not_helpful_count,
                        created_at::text AS created_at, updated_at::text AS updated_at
                 FROM mcp_v2_troubleshooting_guides ORDER BY id",
                &[],
                |row| {
                    Ok(Guide {
                        id: row.try_get("id")?,
                        title: row.try_get("title")?,
                        description: row.try_get("description")?,
                        category_keys: names(row, "category_keys")?,
                        device_names: names(row, "device_names")?,
                        function_names: names(row, "function_names")?,
                        project_keys: names(row, "project_keys")?,
                        symptom: row.try_get("symptom")?,
                        root_cause: row.try_get("root_cause")?,
                        final_solution: row.try_get("final_solution")?,
                        test_log_normal: row.try_get("test_log_normal")?,
                        test_log_debug: row.try_get("test_log_debug")?,
                        notes: row.try_get("notes")?,
                        helpful_count: Some(row.try_get("helpful_count")?),
                        not_helpful_count: Some(row.try_get("not_helpful_count")?),
                        created_at: row.try_get("created_at")?,
                        updated_at: row.try_get("updated_at")?,
                    })
                },
            )?,
            // `to_jsonb` tolerates v1 views from before a column was added.
            Contract::V1 => rows(
                &mut transaction,
                "SELECT (guide->>'id')::bigint AS id,
                        COALESCE(guide->>'title', '') AS title,
                        COALESCE(guide->>'description', '') AS description,
                        COALESCE(guide->>'category', '') AS category,
                        COALESCE(guide->>'device_name', '') AS device_name,
                        COALESCE(guide->>'function_name', '') AS function_name,
                        COALESCE(guide->>'symptom', '') AS symptom,
                        COALESCE(guide->>'root_cause', '') AS root_cause,
                        COALESCE(guide->>'final_solution', '') AS final_solution,
                        COALESCE(guide->>'test_log_normal', '') AS test_log_normal,
                        COALESCE(guide->>'test_log_debug', '') AS test_log_debug,
                        COALESCE(guide->>'notes', '') AS notes,
                        COALESCE(guide->>'created_at', '') AS created_at,
                        COALESCE(guide->>'updated_at', '') AS updated_at
                 FROM (SELECT to_jsonb(v) AS guide FROM mcp_v1_troubleshooting_guides v) guides
                 ORDER BY 1",
                &[],
                |row| {
                    Ok(Guide {
                        id: row.try_get("id")?,
                        title: row.try_get("title")?,
                        description: row.try_get("description")?,
                        category_keys: vec![row.try_get("category")?],
                        device_names: vec![row.try_get("device_name")?],
                        function_names: vec![row.try_get("function_name")?],
                        project_keys: Vec::new(),
                        symptom: row.try_get("symptom")?,
                        root_cause: row.try_get("root_cause")?,
                        final_solution: row.try_get("final_solution")?,
                        test_log_normal: row.try_get("test_log_normal")?,
                        test_log_debug: row.try_get("test_log_debug")?,
                        notes: row.try_get("notes")?,
                        helpful_count: None,
                        not_helpful_count: None,
                        created_at: row.try_get("created_at")?,
                        updated_at: row.try_get("updated_at")?,
                    })
                },
            )?,
        };
        let prefix = match contract {
            Contract::V2 => "mcp_v2_",
            Contract::V1 => "mcp_v1_",
        };
        let steps = rows(
            &mut transaction,
            &format!(
                "SELECT guide_id::bigint AS guide_id, position::bigint AS position, title,
                        instruction, script_snippet, verification
                 FROM {prefix}troubleshooting_steps ORDER BY guide_id, position, id"
            ),
            &[],
            |row| {
                Ok(Step {
                    guide_id: row.try_get("guide_id")?,
                    position: row.try_get("position")?,
                    title: row.try_get("title")?,
                    instruction: row.try_get("instruction")?,
                    script_snippet: row.try_get("script_snippet")?,
                    verification: row.try_get("verification")?,
                })
            },
        )?;
        let mut labels = |view: &str| -> Result<Vec<Label>> {
            if contract == Contract::V1 {
                return Ok(Vec::new());
            }
            rows(
                &mut transaction,
                &format!(
                    "SELECT key, label, sort_order::bigint AS sort_order
                     FROM {view} ORDER BY sort_order, key"
                ),
                &[],
                |row| {
                    Ok(Label {
                        key: row.try_get("key")?,
                        label: row.try_get("label")?,
                        sort_order: row.try_get("sort_order")?,
                    })
                },
            )
        };
        let categories = labels("mcp_v2_troubleshooting_categories")?;
        let projects = labels("mcp_v2_troubleshooting_projects")?;
        transaction.commit()?;
        Ok(Library {
            contract,
            guides,
            steps,
            categories,
            projects,
        })
    }
}

/// Starts a read-only snapshot transaction and reports which versioned web catalog contract exists.
#[derive(Clone, Copy)]
struct CatalogContract {
    mcp_v1: bool,
    mcp_v2: bool,
}

fn read_only(connection: &mut Client) -> Result<(Transaction<'_>, CatalogContract)> {
    let mut transaction = connection
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()?;
    transaction.batch_execute("SET LOCAL statement_timeout = '15s'")?;
    // Catalogs carrying the web ADR-0012 contract expose `mcp_v1_*` views
    // with audited grammar; migration 0015 adds exact per-Function `mcp_v2_*`
    // definition rows. Older catalogs fall back to the base tables and the
    // built-in grammar profiles.
    let row = transaction.query_one(
        "SELECT to_regclass('mcp_v1_functions') IS NOT NULL,
                to_regclass('mcp_v2_function_parameters') IS NOT NULL
                    AND to_regclass('mcp_v2_function_criteria') IS NOT NULL",
        &[],
    )?;
    let contract = CatalogContract {
        mcp_v1: row.try_get(0)?,
        mcp_v2: row.try_get(1)?,
    };
    Ok((transaction, contract))
}

#[derive(Clone, Copy, PartialEq)]
enum Examples {
    Read,
    Skip,
}

enum SnapshotScope<'a> {
    Full,
    Device {
        source: &'a str,
        interface: String,
    },
    Function {
        source: &'a str,
        interface: String,
        name: String,
    },
}

impl PostgresCatalog {
    fn read_device(&self, device: &str, examples: Examples) -> Result<Snapshot> {
        let (source, interface) = crate::device_target(device)?;
        if interface.contains('\0') {
            return Ok(Snapshot::default());
        }
        self.read(
            SnapshotScope::Device {
                source,
                interface: interface.to_ascii_uppercase(),
            },
            examples,
        )
    }

    fn read_function(&self, device: &str, name: &str, examples: Examples) -> Result<Snapshot> {
        let Ok((source, interface)) = crate::device_target(device) else {
            return self.read(SnapshotScope::Full, examples);
        };
        let name = name.trim_end_matches(['\r', '\n']);
        if interface.contains('\0') || name.contains('\0') {
            return Ok(Snapshot::default());
        }
        self.read(
            SnapshotScope::Function {
                source,
                interface: interface.to_ascii_uppercase(),
                name: name.to_ascii_uppercase(),
            },
            examples,
        )
    }

    fn read(&self, scope: SnapshotScope<'_>, examples: Examples) -> Result<Snapshot> {
        let mut connection = self.checkout()?;
        let (mut transaction, contract) = read_only(&mut connection)?;
        let prefix = if contract.mcp_v1 { "mcp_v1_" } else { "" };
        let grammar_columns = if contract.mcp_v1 {
            ", grammar_encoding, grammar_scope"
        } else {
            ""
        };
        // `upper` under the "C" collation folds ASCII only, like `eq_ignore_ascii_case`.
        let (function_filter, params): (&str, Vec<&(dyn ToSql + Sync)>) = match &scope {
            SnapshotScope::Full => ("", Vec::new()),
            SnapshotScope::Device { source, interface } => (
                r#" WHERE source = $1 AND upper(interface COLLATE "C") = $2"#,
                vec![source, interface],
            ),
            SnapshotScope::Function {
                source,
                interface,
                name,
            } => (
                r#" WHERE source = $1 AND upper(interface COLLATE "C") = $2 AND upper(name COLLATE "C") = $3"#,
                vec![source, interface, name],
            ),
        };
        let params = params.as_slice();
        let scoped = |columns: &str, selected: &str| {
            if !params.is_empty() {
                format!(
                    " WHERE ({columns}) IN (SELECT {selected} FROM {prefix}functions{function_filter})"
                )
            } else {
                String::new()
            }
        };
        let linked = scoped("function_source, function_name", "source, name");
        // Examples tolerate a stored key whose case differs from the Function
        // row; the in-memory match in `Engine::function_examples` folds case,
        // so the SQL scope must as well or it drops the row before that check.
        let linked_examples = if !params.is_empty() {
            format!(
                r#" WHERE (upper(function_source COLLATE "C"), upper(function_name COLLATE "C")) IN (SELECT upper(source COLLATE "C"), upper(name COLLATE "C") FROM {prefix}functions{function_filter})"#
            )
        } else {
            String::new()
        };
        let defined = |links: &str| {
            if !params.is_empty() {
                format!(" WHERE name IN (SELECT name FROM {prefix}{links}{linked})")
            } else {
                String::new()
            }
        };
        let mut functions = rows(
            &mut transaction,
            &format!(
                "SELECT source, interface, name, description, convention::BIGINT AS convention, category, execution_role, execution_phase{grammar_columns} FROM {prefix}functions{function_filter} ORDER BY source, interface, name"
            ),
            params,
            |row| {
                Ok(Function {
                    source: row.try_get("source")?,
                    interface: row.try_get("interface")?,
                    name: row.try_get("name")?,
                    description: row.try_get("description")?,
                    convention: row.try_get("convention")?,
                    category: row.try_get("category")?,
                    execution_role: row.try_get("execution_role")?,
                    execution_phase: row.try_get("execution_phase")?,
                    composition_supported: false,
                    audited_grammar: if contract.mcp_v1 {
                        Some(AuditedGrammar {
                            encoding: row.try_get("grammar_encoding")?,
                            scope: row.try_get("grammar_scope")?,
                            script_keys: Vec::new(),
                        })
                    } else {
                        None
                    },
                })
            },
        )?;
        if !matches!(scope, SnapshotScope::Full) && functions.is_empty() {
            transaction.commit()?;
            return Ok(Snapshot::default());
        }
        if contract.mcp_v1 {
            let audited = scoped(
                "function_source, function_interface, function_name",
                "source, interface, name",
            );
            let audits = rows(
                &mut transaction,
                &format!(
                    "SELECT function_source, function_interface, function_name, kind, name, scope FROM mcp_v1_script_key_audits{audited} ORDER BY function_source, function_interface, function_name, kind, name"
                ),
                params,
                |row| {
                    Ok((
                        (
                            row.try_get::<_, String>("function_source")?,
                            row.try_get::<_, String>("function_interface")?,
                            row.try_get::<_, String>("function_name")?,
                        ),
                        ScriptKeyAudit {
                            criterion: row.try_get::<_, String>("kind")? == "criterion",
                            name: row.try_get("name")?,
                            scope: row.try_get("scope")?,
                        },
                    ))
                },
            )?;
            let mut by_function: BTreeMap<(String, String, String), Vec<ScriptKeyAudit>> =
                BTreeMap::new();
            for (key, audit) in audits {
                by_function.entry(key).or_default().push(audit);
            }
            for function in &mut functions {
                if let Some(grammar) = &mut function.audited_grammar
                    && let Some(keys) = by_function.remove(&(
                        function.source.clone(),
                        function.interface.clone(),
                        function.name.clone(),
                    ))
                {
                    grammar.script_keys = keys;
                }
            }
        }
        let parameter_definitions = definitions(
            &mut transaction,
            &format!(
                "{prefix}parameter_definitions{}",
                defined("parameter_links")
            ),
            params,
        )?;
        let criteria_definitions = definitions(
            &mut transaction,
            &format!("{prefix}criteria_definitions{}", defined("criteria_links")),
            params,
        )?;
        let owned_scoped = scoped(
            "function_source, function_interface, function_name",
            "source, interface, name",
        );
        let owned_parameter_definitions = if contract.mcp_v2 {
            owned_definitions(
                &mut transaction,
                &format!("mcp_v2_function_parameters{owned_scoped}"),
                params,
            )?
        } else {
            Vec::new()
        };
        let owned_criteria_definitions = if contract.mcp_v2 {
            owned_definitions(
                &mut transaction,
                &format!("mcp_v2_function_criteria{owned_scoped}"),
                params,
            )?
        } else {
            Vec::new()
        };
        let parameter_links = links(
            &mut transaction,
            &format!("{prefix}parameter_links{linked}"),
            params,
        )?;
        let criteria_links = links(
            &mut transaction,
            &format!("{prefix}criteria_links{linked}"),
            params,
        )?;
        let examples = if examples == Examples::Skip {
            Vec::new()
        } else {
            rows(
                &mut transaction,
                &format!(
                    "SELECT function_source, device_name, function_name, script, meaning FROM {prefix}examples{linked_examples} ORDER BY id"
                ),
                params,
                |row| {
                    Ok(Example {
                        function_source: row.try_get("function_source")?,
                        device_name: row.try_get("device_name")?,
                        function_name: row.try_get("function_name")?,
                        script: row.try_get("script")?,
                        meaning: row.try_get("meaning")?,
                    })
                },
            )?
        };
        transaction.commit()?;
        Ok(Snapshot {
            functions,
            parameter_definitions,
            criteria_definitions,
            parameter_links,
            criteria_links,
            examples,
            owned_parameter_definitions,
            owned_criteria_definitions,
        })
    }
}

fn rows<Output>(
    transaction: &mut Transaction<'_>,
    sql: &str,
    params: &[&(dyn ToSql + Sync)],
    map: impl FnMut(&Row) -> Result<Output>,
) -> Result<Vec<Output>> {
    transaction.query(sql, params)?.iter().map(map).collect()
}

fn definitions(
    transaction: &mut Transaction<'_>,
    table: &str,
    params: &[&(dyn ToSql + Sync)],
) -> Result<Vec<Definition>> {
    rows(
        transaction,
        &format!(
            "SELECT name, device_name, description, type, unit, default_value, allowed_values, cardinality, value_pattern, required::BIGINT AS required FROM {table} ORDER BY name, device_name"
        ),
        params,
        |row| {
            Ok(Definition {
                name: row.try_get("name")?,
                device_name: row.try_get("device_name")?,
                description: row.try_get("description")?,
                kind: row.try_get("type")?,
                unit: row.try_get("unit")?,
                default_value: row.try_get("default_value")?,
                allowed_values: row.try_get("allowed_values")?,
                cardinality: row.try_get("cardinality")?,
                value_pattern: row.try_get("value_pattern")?,
                required: row.try_get::<_, i64>("required")? != 0,
            })
        },
    )
}

fn owned_definitions(
    transaction: &mut Transaction<'_>,
    table: &str,
    params: &[&(dyn ToSql + Sync)],
) -> Result<Vec<OwnedDefinition>> {
    rows(
        transaction,
        &format!(
            "SELECT function_source, function_interface, function_name, name, description, type, unit, default_value, allowed_values, cardinality, value_pattern, required::BIGINT AS required FROM {table} ORDER BY function_source, function_interface, function_name, position, name"
        ),
        params,
        |row| {
            let function_interface: String = row.try_get("function_interface")?;
            Ok(OwnedDefinition {
                function_source: row.try_get("function_source")?,
                function_interface: function_interface.clone(),
                function_name: row.try_get("function_name")?,
                definition: Definition {
                    name: row.try_get("name")?,
                    device_name: function_interface,
                    description: row.try_get("description")?,
                    kind: row.try_get("type")?,
                    unit: row.try_get("unit")?,
                    default_value: row.try_get("default_value")?,
                    allowed_values: row.try_get("allowed_values")?,
                    cardinality: row.try_get("cardinality")?,
                    value_pattern: row.try_get("value_pattern")?,
                    required: row.try_get::<_, i64>("required")? != 0,
                },
            })
        },
    )
}

fn links(
    transaction: &mut Transaction<'_>,
    table: &str,
    params: &[&(dyn ToSql + Sync)],
) -> Result<Vec<Link>> {
    rows(
        transaction,
        &format!(
            "SELECT name, function_source, function_name, device_name, position::BIGINT AS position, required::BIGINT AS required FROM {table} ORDER BY id"
        ),
        params,
        |row| {
            Ok(Link {
                name: row.try_get("name")?,
                function_source: row.try_get("function_source")?,
                function_name: row.try_get("function_name")?,
                device_name: row.try_get("device_name")?,
                position: row.try_get("position")?,
                required: row.try_get::<_, i64>("required")? != 0,
            })
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Engine;
    use std::{
        io::{Read, Write},
        process::{Child, Command, Stdio},
    };

    struct Fixture {
        admin: Client,
        schema: String,
        catalog: PostgresCatalog,
    }

    impl Fixture {
        fn empty() -> Result<Self> {
            let dsn = env::var("TEST_DATABASE_URL").map_err(|_| Error::InvalidInput {
                field: "TEST_DATABASE_URL".into(),
                message: "PostgreSQL fixture tests require an authorized disposable test database"
                    .into(),
            })?;
            let mut catalog = PostgresCatalog::new(&dsn)?;
            let mut admin = catalog.connect()?;
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|error| Error::Knowledge(error.to_string()))?
                .as_nanos();
            // Parallel tests can read the same coarse Windows clock tick.
            static NEXT_SCHEMA: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let sequence = NEXT_SCHEMA.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let schema = format!("sf_test_{}_{}_{}", std::process::id(), stamp, sequence);
            admin.batch_execute(&format!("CREATE SCHEMA {schema}"))?;
            catalog.config.options(&format!("-c search_path={schema}"));
            Ok(Self {
                admin,
                schema,
                catalog,
            })
        }

        fn new() -> Result<Self> {
            let fixture = Self::empty()?;
            let mut connection = fixture.catalog.connect()?;
            let sql = include_str!("../tests/fixtures/schema.sql").replace(
                "INTEGER PRIMARY KEY",
                "INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY",
            );
            connection.batch_execute(&sql)?;
            connection.batch_execute(
                "INSERT INTO functions (source, interface, name, convention)
                 VALUES ('BUILT-IN', 'SSH', 'SENDSTR', 1);
                 INSERT INTO parameter_definitions (name, device_name, required, value_pattern)
                 VALUES ('DATA', 'SSH', 1, '<data>');
                 INSERT INTO criteria_definitions (name) VALUES ('EXPECTED');
                 INSERT INTO parameter_links (function_source, function_name, device_name, name, required)
                 VALUES ('BUILT-IN', 'SENDSTR', 'SSH', 'DATA', 1);
                 INSERT INTO criteria_links (function_source, function_name, name, position)
                 VALUES ('BUILT-IN', 'SENDSTR', 'EXPECTED', 2);
                 INSERT INTO examples (function_source, function_name, script)
                 VALUES ('BUILT-IN', 'SENDSTR', 'SSH|SENDSTR|payload|NULL|1|NEXT|FAIL');
                 ALTER TABLE functions RENAME TO functions_data;
                 CREATE FUNCTION require_snapshot_mode() RETURNS TEXT LANGUAGE plpgsql AS $$
                 BEGIN
                     IF current_setting('transaction_read_only') <> 'on'
                        OR current_setting('transaction_isolation') <> 'repeatable read' THEN
                         RAISE EXCEPTION 'catalog snapshot must be read-only and repeatable-read';
                     END IF;
                     RETURN 'BUILT-IN';
                 END;
                 $$;
                 CREATE VIEW functions AS
                 SELECT id, require_snapshot_mode() AS source, interface, name, description,
                        convention, category, execution_role, execution_phase, created_at, updated_at
                 FROM functions_data;",
            )?;
            Ok(fixture)
        }

        fn new_web_contract() -> Result<Self> {
            let fixture = Self::empty()?;
            let migration_dir =
                env::var("WEB_POSTGRES_MIGRATIONS_DIR").map_err(|_| Error::InvalidInput {
                    field: "WEB_POSTGRES_MIGRATIONS_DIR".into(),
                    message: "set this to the web repository's postgres_migrations directory"
                        .into(),
                })?;
            let mut migrations = Vec::new();
            for entry in fs::read_dir(&migration_dir)? {
                let entry = entry?;
                let path = entry.path();
                if !entry.file_type()?.is_file()
                    || path.extension().and_then(|extension| extension.to_str()) != Some("sql")
                {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                let version = name
                    .split_once('_')
                    .map(|(version, _)| version)
                    .ok_or_else(|| Error::Knowledge(format!("invalid migration filename: {name}")))?
                    .parse::<i32>()
                    .map_err(|error| {
                        Error::Knowledge(format!("invalid migration version in {name}: {error}"))
                    })?;
                migrations.push((version, name, path));
            }
            migrations.sort_by_key(|(version, _, _)| *version);
            if migrations.is_empty() {
                return Err(Error::Knowledge(format!(
                    "no PostgreSQL migration SQL files found in {migration_dir}"
                )));
            }
            for pair in migrations.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return Err(Error::Knowledge(format!(
                        "duplicate PostgreSQL migration version {}",
                        pair[0].0
                    )));
                }
            }

            let mut connection = fixture.catalog.connect()?;
            connection.batch_execute(
                "CREATE TABLE schema_migrations (
                    version INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    applied_at TEXT NOT NULL
                )",
            )?;
            for (version, name, path) in migrations {
                let sql = fs::read_to_string(path)?;
                connection.batch_execute(&sql)?;
                connection.execute(
                    "INSERT INTO schema_migrations (version, name, applied_at)
                     VALUES ($1, $2, 'fixture')",
                    &[&version, &name],
                )?;
            }
            Ok(fixture)
        }

        fn web_database_url(&self) -> Result<String> {
            let dsn = env::var("TEST_DATABASE_URL").map_err(|_| Error::InvalidInput {
                field: "TEST_DATABASE_URL".into(),
                message: "set this to an authorized disposable test database".into(),
            })?;
            let mut url = Url::parse(&dsn).map_err(|_| Error::InvalidInput {
                field: "TEST_DATABASE_URL".into(),
                message: "expected a PostgreSQL URL".into(),
            })?;
            let mut pairs = url
                .query_pairs()
                .filter(|(key, _)| key != "search_path")
                .map(|(key, value)| (key.into_owned(), value.into_owned()))
                .collect::<Vec<_>>();
            url.query_pairs_mut().clear();
            for (key, value) in pairs.drain(..) {
                url.query_pairs_mut().append_pair(&key, &value);
            }
            url.query_pairs_mut()
                .append_pair("search_path", &self.schema);
            Ok(url.to_string())
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = self
                .admin
                .batch_execute(&format!("DROP SCHEMA {} CASCADE", self.schema));
        }
    }

    struct WebApi {
        child: Child,
        address: String,
    }

    impl WebApi {
        fn start(binary: &std::ffi::OsStr, database_url: &str) -> Result<Self> {
            let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            let address = listener.local_addr()?.to_string();
            drop(listener);
            let child = Command::new(binary)
                .arg("--addr")
                .arg(&address)
                .env("DATABASE_URL", database_url)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;
            let mut api = Self { child, address };
            api.wait_until_ready()?;
            Ok(api)
        }

        fn wait_until_ready(&mut self) -> Result<()> {
            let mut last_error = "no health response".to_string();
            for _ in 0..50 {
                if let Some(status) = self.child.try_wait()? {
                    return Err(Error::Knowledge(format!(
                        "web API exited before becoming ready ({status})"
                    )));
                }
                match http_get(&self.address, "/health") {
                    Ok((200, body)) if body.contains("\"status\":\"ok\"") => return Ok(()),
                    Ok((status, _)) => {
                        last_error = format!("health endpoint returned HTTP {status}")
                    }
                    Err(error) => last_error = error.to_string(),
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(Error::Knowledge(format!(
                "web API did not become ready: {last_error}"
            )))
        }

        fn readiness(&self) -> Result<serde_json::Value> {
            let (status, body) = http_get(&self.address, "/api/mcp-readiness")?;
            if status != 200 {
                return Err(Error::Knowledge(format!(
                    "web readiness endpoint returned HTTP {status}"
                )));
            }
            serde_json::from_str(&body)
                .map_err(|error| Error::Knowledge(format!("invalid readiness JSON: {error}")))
        }
    }

    impl Drop for WebApi {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn http_get(address: &str, path: &str) -> Result<(u16, String)> {
        let socket = address
            .parse()
            .map_err(|error| Error::Knowledge(format!("invalid loopback address: {error}")))?;
        let mut stream = std::net::TcpStream::connect_timeout(&socket, Duration::from_secs(1))?;
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\nAccept: application/json\r\n\r\n"
        )?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response)?;
        let response = String::from_utf8(response)
            .map_err(|error| Error::Knowledge(format!("invalid HTTP response: {error}")))?;
        let (headers, body) = response
            .split_once("\r\n\r\n")
            .ok_or_else(|| Error::Knowledge("malformed HTTP response".into()))?;
        let status = headers
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .ok_or_else(|| Error::Knowledge("missing HTTP status".into()))?
            .parse::<u16>()
            .map_err(|error| Error::Knowledge(format!("invalid HTTP status: {error}")))?;
        Ok((status, body.to_string()))
    }

    #[test]
    #[cfg(feature = "mcp")]
    fn postgres_broad_listing_does_not_read_examples() -> Result<()> {
        use crate::mcp::{GetFunctionRequest, ListFunctionsRequest, McpServer};
        use rmcp::handler::server::wrapper::Parameters;

        let fixture = Fixture::new()?;
        let mut connection = fixture.catalog.connect()?;
        let server = McpServer::new(std::sync::Arc::new(fixture.catalog.clone()));
        let runtime = tokio::runtime::Runtime::new()?;
        connection.batch_execute("ALTER TABLE examples RENAME TO examples_data")?;
        let listing = runtime
            .block_on(server.list_functions(Parameters(ListFunctionsRequest {
                device_name: "SSH".into(),
                limit: None,
            })))
            .map_err(|error| Error::Knowledge(error.to_string()))?;
        assert_ne!(listing.is_error, Some(true), "{listing:?}");
        let listing = listing.structured_content.unwrap_or_default();
        assert_eq!(listing["device"]["script_interface"], "SSH");
        assert_eq!(listing["functions"][0]["name"], "SENDSTR");
        assert!(listing["functions"][0]["id"].is_i64());
        assert_eq!(listing["device"]["description"], "");
        assert!(listing["device"]["id"].is_null());

        connection.batch_execute(
            "CREATE VIEW mcp_v1_device_metadata AS
             SELECT * FROM (VALUES ('ssh'::text, 'DLL'::text, 'Wrong source'::text),
               ('ssh', 'BUILT-IN', 'Remote shell')) AS metadata(interface, source, description)",
        )?;
        assert_eq!(
            fixture
                .catalog
                .function_directory("SSH", None)?
                .device_description
                .as_deref(),
            Some("Remote shell")
        );
        assert!(
            fixture
                .catalog
                .function_directory("SSH", None)?
                .device_id
                .is_none()
        );
        connection.batch_execute(
            "CREATE OR REPLACE VIEW mcp_v1_device_metadata AS
             SELECT * FROM (VALUES ('ssh'::text, 'DLL'::text, 'Wrong source'::text, 7::bigint),
               ('ssh', 'BUILT-IN', 'Remote shell', 17)) AS metadata(interface, source, description, id)",
        )?;
        assert_eq!(
            fixture.catalog.function_directory("SSH", None)?.device_id,
            Some(17)
        );

        connection.batch_execute("ALTER TABLE examples_data RENAME TO examples")?;
        let point = runtime
            .block_on(server.get_function(Parameters(GetFunctionRequest {
                device: "SSH".into(),
                name: "SENDSTR".into(),
                device_scope: None,
            })))
            .map_err(|error| Error::Knowledge(error.to_string()))?;
        assert_ne!(point.is_error, Some(true));
        assert_eq!(
            point
                .structured_content
                .as_ref()
                .map(|value| &value["examples"][0]["script"]),
            Some(&serde_json::json!("SSH|SENDSTR|payload|NULL|1|NEXT|FAIL"))
        );
        Ok(())
    }

    #[test]
    #[cfg(feature = "mcp")]
    fn postgres_get_function_miss_skips_remaining_catalog_reads() -> Result<()> {
        use crate::mcp::{GetFunctionRequest, McpServer};
        use rmcp::handler::server::wrapper::Parameters;

        let fixture = Fixture::new()?;
        let mut connection = fixture.catalog.connect()?;
        connection.batch_execute(
            "ALTER TABLE parameter_definitions RENAME TO parameter_definitions_data",
        )?;
        let server = McpServer::new(std::sync::Arc::new(fixture.catalog.clone()));
        let result = tokio::runtime::Runtime::new()?
            .block_on(server.get_function(Parameters(GetFunctionRequest {
                device: "SSH".into(),
                name: "MISSING".into(),
                device_scope: None,
            })))
            .map_err(|error| Error::Knowledge(error.to_string()))?;
        assert_eq!(result.is_error, Some(true));
        assert_eq!(
            result.structured_content,
            Some(serde_json::json!({"error": {
                "code": "unknown_function",
                "message": "unknown function: SSH/MISSING",
                "diagnostics": []
            }}))
        );
        Ok(())
    }

    #[test]
    #[cfg(feature = "mcp")]
    fn postgres_nul_names_report_unknown_function() -> Result<()> {
        use crate::mcp::{GetFunctionRequest, McpServer, ValidateLineRequest};
        use crate::model::ComposeRequest;
        use rmcp::handler::server::wrapper::Parameters;

        let fixture = Fixture::new()?;
        let server = McpServer::new(std::sync::Arc::new(fixture.catalog.clone()));
        let runtime = tokio::runtime::Runtime::new()?;

        let get = |device: &str, name: &str| {
            runtime.block_on(server.get_function(Parameters(GetFunctionRequest {
                device: device.into(),
                name: name.into(),
                device_scope: None,
            })))
        };
        for (device, name) in [("SSH", "SE\0NDSTR"), ("SS\0H", "SENDSTR")] {
            let result = get(device, name).map_err(|error| Error::Knowledge(error.to_string()))?;
            assert_eq!(result.is_error, Some(true));
            assert_eq!(
                result
                    .structured_content
                    .as_ref()
                    .map(|value| &value["error"]["code"]),
                Some(&serde_json::json!("unknown_function")),
                "{device:?}/{name:?}"
            );
        }

        let compose = |device: &str, function: &str| {
            runtime.block_on(server.compose_line(Parameters(ComposeRequest {
                device: device.into(),
                function: function.into(),
                params: Default::default(),
                device_scope: None,
                criteria: Default::default(),
                param_sections: Vec::new(),
                criteria_sections: Vec::new(),
                timeout: 1,
                pass_path: None,
                fail_path: None,
                error_code: None,
            })))
        };
        for (device, function) in [("SSH", "SE\0NDSTR"), ("SS\0H", "SENDSTR")] {
            let result =
                compose(device, function).map_err(|error| Error::Knowledge(error.to_string()))?;
            assert_eq!(result.is_error, Some(true));
            assert_eq!(
                result
                    .structured_content
                    .as_ref()
                    .map(|value| &value["error"]["code"]),
                Some(&serde_json::json!("unknown_function")),
                "{device:?}/{function:?}"
            );
        }

        let validate = |line: &str| {
            runtime.block_on(server.validate_line(Parameters(ValidateLineRequest {
                line: line.into(),
                device_scope: None,
                include_fields: false,
            })))
        };
        for line in [
            "SSH|SE\0NDSTR|x|NULL|1|NEXT|FAIL",
            "SS\0H|SENDSTR|x|NULL|1|NEXT|FAIL",
        ] {
            let result = validate(line).map_err(|error| Error::Knowledge(error.to_string()))?;
            assert_ne!(result.is_error, Some(true));
            let diagnostics = result
                .structured_content
                .as_ref()
                .map(|value| &value["diagnostics"])
                .and_then(|value| value.as_array());
            assert!(
                diagnostics.is_some_and(|diagnostics| diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic["code"] == "unknown_function")),
                "{line:?}: {result:?}"
            );
        }
        Ok(())
    }

    #[test]
    #[cfg(feature = "mcp")]
    fn postgres_validation_does_not_read_examples() -> Result<()> {
        use crate::mcp::{GetFunctionRequest, McpServer, ValidateLineRequest};
        use rmcp::handler::server::wrapper::Parameters;

        let fixture = Fixture::new()?;
        let mut connection = fixture.catalog.connect()?;
        let server = McpServer::new(std::sync::Arc::new(fixture.catalog.clone()));
        let runtime = tokio::runtime::Runtime::new()?;
        let call = |result: std::result::Result<rmcp::model::CallToolResult, rmcp::ErrorData>| {
            let result = result.map_err(|error| Error::Knowledge(error.to_string()))?;
            assert_ne!(result.is_error, Some(true), "{result:?}");
            Ok::<_, Error>(result.structured_content)
        };
        let line = "SSH|SENDSTR|payload|NULL|1|NEXT|FAIL";
        let bundle: crate::bundle::ValidateBundleRequest = serde_json::from_value(serde_json::json!({
            "files": [{"name": "MAIN_FLOW.ini", "text": "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"SSH|SENDSTR|payload|NULL|1|NEXT|FAIL\"\n"}],
            "selected_flow": "[TEST FLOW:Normal]",
            "dialect": "standard"
        }))
        .map_err(|error| Error::Knowledge(error.to_string()))?;
        let validate = || {
            let line_report =
                runtime.block_on(server.validate_line(Parameters(ValidateLineRequest {
                    line: line.into(),
                    device_scope: None,
                    include_fields: false,
                })));
            let bundle_report =
                runtime.block_on(server.validate_ini_bundle(Parameters(bundle.clone())));
            Ok::<_, Error>((call(line_report)?, call(bundle_report)?))
        };
        let original = validate()?;
        let engine = crate::Engine::new(fixture.catalog.snapshot()?);
        let full_snapshot_reports = (
            serde_json::to_value(engine.validate_line(line, None)?).ok(),
            serde_json::to_value(crate::bundle::validate(bundle.clone(), &engine)?).ok(),
        );
        assert_eq!(original, full_snapshot_reports);
        assert_eq!(
            original.0.as_ref().map(|report| &report["segments"][1]),
            Some(&serde_json::json!("SENDSTR"))
        );

        connection.batch_execute("ALTER TABLE examples RENAME TO examples_data")?;
        assert_eq!(validate()?, original);

        connection.batch_execute("ALTER TABLE examples_data RENAME TO examples")?;
        let schema = call(
            runtime.block_on(server.get_function(Parameters(GetFunctionRequest {
                device: "SSH".into(),
                name: "SENDSTR".into(),
                device_scope: None,
            }))),
        )?;
        assert_eq!(
            schema.as_ref().map(|value| &value["examples"][0]["script"]),
            Some(&serde_json::json!("SSH|SENDSTR|payload|NULL|1|NEXT|FAIL"))
        );
        Ok(())
    }

    #[test]
    #[cfg(feature = "mcp")]
    fn postgres_plan_comparison_and_line_composition_do_not_read_examples() -> Result<()> {
        use crate::mcp::McpServer;
        use rmcp::handler::server::wrapper::Parameters;
        use serde_json::json;

        let fixture = Fixture::new()?;
        let mut connection = fixture.catalog.connect()?;
        connection.batch_execute("DELETE FROM criteria_links")?;
        let server = McpServer::new(std::sync::Arc::new(fixture.catalog.clone()));
        let runtime = tokio::runtime::Runtime::new()?;
        let comparison: crate::bundle::plan::ComparePlanRequest = serde_json::from_value(json!({
            "bundle": {
                "files": [{"name": "MAIN_FLOW.ini", "text": "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"SSH|SENDSTR|payload|NULL|1|QUIT|FAIL\"\n"}],
                "selected_flow": "[TEST FLOW:Normal]",
                "dialect": "standard"
            },
            "plan": {
                "controlling_source": "plan", "station": "Normal",
                "sources": [{"id": "plan", "revision": "1", "kind": "test_plan", "approved": true}],
                "requirements": [{
                    "id": "SAVE", "applicability": "mandatory",
                    "provenance": [{"source_id": "plan", "revision": "1", "excerpt": "Save payload"}],
                    "test": {"purpose": "save", "procedure": {
                        "device": "SSH", "function": "SENDSTR", "parameters": "payload", "criteria": "NULL"
                    }}
                }]
            },
            "flow_variant": "normal"
        }))
        .map_err(|error| Error::Knowledge(error.to_string()))?;
        let compose = crate::ComposeRequest {
            device: "SSH".into(),
            function: "SENDSTR".into(),
            params: [("DATA".into(), crate::model::Value::Single("payload".into()))].into(),
            device_scope: None,
            criteria: Default::default(),
            param_sections: Vec::new(),
            criteria_sections: Vec::new(),
            timeout: 1,
            pass_path: Some("NEXT".into()),
            fail_path: Some("FAIL".into()),
            error_code: None,
        };
        let engine = crate::Engine::new(fixture.catalog.snapshot()?);
        let expected = [
            crate::bundle::plan::compare(comparison.clone(), &engine)?,
            serde_json::to_value(engine.compose_line(compose.clone())?)
                .map_err(|error| Error::Knowledge(error.to_string()))?,
        ];
        assert_eq!(expected[0]["coverage"][0]["status"], "matched");
        assert_eq!(expected[1]["line"], "SSH|SENDSTR|payload|NULL|1|NEXT|FAIL");

        connection.batch_execute("ALTER TABLE examples RENAME TO examples_data")?;
        let actual = runtime.block_on(async {
            [
                server.compare_plan_to_bundle(Parameters(comparison)).await,
                server.compose_line(Parameters(compose)).await,
            ]
        });
        for (result, expected) in actual.into_iter().zip(expected) {
            let result = result.map_err(|error| Error::Knowledge(error.to_string()))?;
            assert_ne!(result.is_error, Some(true), "{result:?}");
            assert_eq!(result.structured_content, Some(expected));
        }
        Ok(())
    }

    #[test]
    fn postgres_function_snapshot_matches_full_snapshot_lookups() -> Result<()> {
        let fixture = Fixture::empty()?;
        let mut connection = fixture.catalog.connect()?;
        connection.batch_execute(&include_str!("../tests/fixtures/schema.sql").replace(
            "INTEGER PRIMARY KEY",
            "INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY",
        ))?;
        connection.batch_execute(
            "INSERT INTO functions (source, interface, name, convention) VALUES
                 ('BUILT-IN', 'SSH', 'SENDSTR', 1), ('BUILT-IN', 'SSH', 'OPEN', 1),
                 ('BUILT-IN', 'SSH', 'open', 1), ('BUILT-IN', 'SSH', 'ÄX', 1),
                 ('DLL', 'WIFI_TEST', 'TX_MULTI_VERIFICATION', 2),
                 ('DLL', 'IOT', 'TX_MULTI_VERIFICATION', 2), ('DLL', 'WIFI_TEST', 'RX', 2);
             INSERT INTO parameter_definitions (name, device_name, required) VALUES
                 ('DATA', 'SSH', 1), ('DATA', '', 0), ('ANT', '', 1), ('ANT', 'IOT', 0),
                 ('CHANNEL', '', 1);
             INSERT INTO criteria_definitions (name, device_name) VALUES
                 ('EXPECTED', ''), ('POWER', ''), ('POWER', 'IOT'), ('PER', '');
             INSERT INTO parameter_links (function_source, function_name, device_name, name, position) VALUES
                 ('BUILT-IN', 'SENDSTR', 'SSH', 'DATA', 1), ('BUILT-IN', 'OPEN', '', 'DATA', 1),
                 ('DLL', 'TX_MULTI_VERIFICATION', '', 'ANT', 1),
                 ('DLL', 'TX_MULTI_VERIFICATION', 'IOT', 'ANT', 1), ('DLL', 'RX', '', 'CHANNEL', 1);
             INSERT INTO criteria_links (function_source, function_name, device_name, name, position) VALUES
                 ('BUILT-IN', 'SENDSTR', '', 'EXPECTED', 1),
                 ('DLL', 'TX_MULTI_VERIFICATION', '', 'POWER', 1), ('DLL', 'RX', '', 'PER', 1);
             INSERT INTO examples (function_source, function_name, device_name, script) VALUES
                 ('BUILT-IN', 'SENDSTR', '', 'SSH|SENDSTR|payload|NULL|1|NEXT|FAIL'),
                 ('DLL', 'TX_MULTI_VERIFICATION', 'IOT', 'DLLIOT|TX_MULTI_VERIFICATION|ANT=1|NULL|1|NULL|NULL|NULL'),
                 ('DLL', 'tx_multi_verification', 'WIFI_TEST', 'DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=1|NULL|1|NULL|NULL|NULL'),
                 ('DLL', 'RX', '', 'DLLWIFI_TEST|RX|CHANNEL=1|NULL|1|NULL|NULL|NULL');
             INSERT INTO functions (source, interface, name, convention) VALUES
                 ('BUILT-IN', 'DLLWIFI_TEST', 'TX_MULTI_VERIFICATION', 2),
                 ('BUILT-IN', 'ÉCHO', 'F', 1);",
        )?;
        let lookups = [
            ("SSH", "SENDSTR", None),
            ("ssh", "sendstr", Some("ssh")),
            ("SSH", "OPEN", None),
            ("SSH", "ÄX", None),
            ("SSH", "äx", None),
            ("SSH", "MISSING", None),
            ("DLLWIFI_TEST", "tx_multi_verification", Some("iot")),
            ("DLLIOT#QUICK", "TX_MULTI_VERIFICATION", None),
            (" SSH", "SENDSTR", None),
        ];
        let lines = [
            "SSH|SENDSTR|payload|NULL|1|NEXT|FAIL",
            "DLLIOT|TX_MULTI_VERIFICATION|ANT=1|POWER=1|1|NULL|NULL|NULL",
            "SSH|OPEN|DUT|NULL|1|NEXT|FAIL",
            "SSH",
            "; SSH|SENDSTR|payload|NULL|1|NEXT|FAIL",
        ];
        let outcome = |result: Result<String>| result.unwrap_or_else(|error| error.to_string());
        let assert_lookups_match = |catalog: &PostgresCatalog| -> Result<()> {
            let full = crate::Engine::new(catalog.snapshot()?);
            for (device, name, scope) in lookups {
                let scoped = crate::Engine::new(catalog.function_snapshot(device, name)?);
                let get = |engine: &crate::Engine| {
                    outcome(engine.get_function(device, name, scope).and_then(|schema| {
                        serde_json::to_string(&schema)
                            .map_err(|error| Error::Knowledge(error.to_string()))
                    }))
                };
                assert_eq!(get(&scoped), get(&full), "{device}/{name}");
            }
            for line in lines {
                let mut fields = line.split('|');
                let device = fields.next().unwrap_or_default();
                let name = fields.next().unwrap_or_default();
                let scoped = crate::Engine::new(catalog.function_snapshot(device, name)?);
                let validate = |engine: &crate::Engine| {
                    outcome(engine.validate_line(line, None).and_then(|report| {
                        serde_json::to_string(&report)
                            .map_err(|error| Error::Knowledge(error.to_string()))
                    }))
                };
                assert_eq!(validate(&scoped), validate(&full), "{line}");
            }
            Ok(())
        };
        let assert_device_snapshots_match = |catalog: &PostgresCatalog| -> Result<()> {
            let full = crate::Engine::new(catalog.snapshot()?);
            for (device, function_count) in [
                ("ssh", 4),
                ("DLLwifi_test#PROXY", 2),
                ("dllwifi_test", 2),
                ("Écho", 1),
                ("écho", 0),
                ("MISSING", 0),
                ("\0", 0),
            ] {
                let snapshot = catalog.device_snapshot(device)?;
                assert_eq!(snapshot.functions.len(), function_count, "{device:?}");
                assert!(snapshot.examples.is_empty(), "{device:?}");
                let scoped = crate::Engine::new(snapshot);
                // Scoped snapshots cannot suggest other devices, so compare error codes only.
                let listed = |engine: &crate::Engine| match engine.list_functions(Some(device)) {
                    Ok(functions) => serde_json::json!(functions),
                    Err(error) => serde_json::json!(error.code()),
                };
                assert_eq!(listed(&scoped), listed(&full), "{device:?}");
                let scoped = crate::Engine::new(catalog.device_snapshot_with_examples(device)?);
                let examples = |engine: &crate::Engine| match engine.list_examples(
                    &crate::discovery::ExampleQuery {
                        device: Some(device.into()),
                        ..Default::default()
                    },
                ) {
                    Ok(page) => serde_json::json!(page),
                    Err(error) => serde_json::json!(error.code()),
                };
                assert_eq!(examples(&scoped), examples(&full), "{device:?}");
            }
            let wifi = catalog.device_snapshot("DLLWIFI_TEST")?;
            assert_eq!(wifi.parameter_definitions.len(), 3);
            assert_eq!(wifi.criteria_definitions.len(), 3);
            assert_eq!(wifi.parameter_links.len(), 3);
            assert_eq!(wifi.criteria_links.len(), 2);
            Ok(())
        };

        // An Example stored under a differently-cased key still resolves:
        // `function_snapshot` scopes examples at SQL level, so this is the only
        // check that would catch a case-sensitive `linked_examples` regression.
        let assert_case_folded_example = |catalog: &PostgresCatalog| -> Result<()> {
            let engine = crate::Engine::new(
                catalog.function_snapshot("DLLWIFI_TEST", "TX_MULTI_VERIFICATION")?,
            );
            let schema = engine.get_function("DLLWIFI_TEST", "tx_multi_verification", None)?;
            assert_eq!(schema.examples.len(), 1);
            assert_eq!(schema.examples[0].function_name, "tx_multi_verification");
            Ok(())
        };

        assert_lookups_match(&fixture.catalog)?;
        assert_device_snapshots_match(&fixture.catalog)?;
        assert_case_folded_example(&fixture.catalog)?;
        let scoped = fixture
            .catalog
            .function_snapshot("DLLIOT", "tx_multi_verification")?;
        assert_eq!(scoped.functions.len(), 1);
        assert_eq!(scoped.parameter_definitions.len(), 2);
        assert_eq!(scoped.criteria_definitions.len(), 2);
        assert_eq!(scoped.parameter_links.len(), 2);
        assert_eq!(scoped.criteria_links.len(), 1);
        assert_eq!(scoped.examples.len(), 2);

        connection.batch_execute(
            "CREATE VIEW mcp_v1_functions AS
             SELECT *, 'named'::TEXT AS grammar_encoding, 'line'::TEXT AS grammar_scope FROM functions;
             CREATE TABLE mcp_v1_script_key_audits AS
             SELECT source AS function_source, interface AS function_interface,
                    name AS function_name, 'parameter'::TEXT AS kind, 'ANT'::TEXT AS name,
                    'line'::TEXT AS scope
             FROM functions;
             CREATE VIEW mcp_v1_parameter_definitions AS SELECT * FROM parameter_definitions;
             CREATE VIEW mcp_v1_criteria_definitions AS SELECT * FROM criteria_definitions;
             CREATE VIEW mcp_v1_parameter_links AS SELECT * FROM parameter_links;
             CREATE VIEW mcp_v1_criteria_links AS SELECT * FROM criteria_links;
             CREATE VIEW mcp_v1_examples AS SELECT * FROM examples;",
        )?;
        assert_lookups_match(&fixture.catalog)?;
        assert_device_snapshots_match(&fixture.catalog)?;
        assert_case_folded_example(&fixture.catalog)?;
        let scoped = fixture
            .catalog
            .function_snapshot("DLLIOT", "TX_MULTI_VERIFICATION")?;
        assert_eq!(scoped.functions.len(), 1);
        assert_eq!(
            scoped.functions[0]
                .audited_grammar
                .as_ref()
                .map(|grammar| grammar.script_keys.len()),
            Some(1)
        );
        Ok(())
    }

    #[test]
    fn postgres_snapshot_is_read_only_repeatable_and_maps_catalog_rows() -> Result<()> {
        let fixture = Fixture::new()?;
        let snapshot = fixture.catalog.snapshot()?;
        assert_eq!(snapshot.functions.len(), 1);
        assert_eq!(snapshot.functions[0].convention, Some(1));
        assert_eq!(snapshot.parameter_definitions.len(), 1);
        assert!(snapshot.parameter_definitions[0].required);
        assert_eq!(snapshot.parameter_definitions[0].default_value, None);
        assert_eq!(snapshot.criteria_definitions.len(), 1);
        assert_eq!(snapshot.parameter_links.len(), 1);
        assert_eq!(snapshot.parameter_links[0].position, None);
        assert!(snapshot.parameter_links[0].required);
        assert_eq!(snapshot.criteria_links[0].position, Some(2));
        assert_eq!(snapshot.examples.len(), 1);
        assert!(snapshot.functions[0].audited_grammar.is_none());
        Ok(())
    }

    #[test]
    fn postgres_snapshot_reads_mcp_v1_contract_grammar() -> Result<()> {
        let fixture = Fixture::new()?;
        let mut connection = fixture.catalog.connect()?;
        connection.batch_execute(
            // The fixture's `functions` view reports every source as BUILT-IN
            // (snapshot-mode guard), so grammar rows use that source too.
            "INSERT INTO functions_data (source, interface, name, convention)
             VALUES ('DLL', 'WIFI_TEST', 'TX_MULTI_VERIFICATION', 2);
             CREATE TABLE function_grammars (function_source TEXT, function_interface TEXT,
                 function_name TEXT, encoding TEXT, scope TEXT);
             INSERT INTO function_grammars VALUES ('BUILT-IN', 'WIFI_TEST', 'TX_MULTI_VERIFICATION', 'named', 'line');
             CREATE VIEW mcp_v1_functions AS
             SELECT f.source, f.interface, f.name, f.description, f.convention, f.category,
                    f.execution_role, f.execution_phase,
                    COALESCE(g.encoding, '') AS grammar_encoding, COALESCE(g.scope, '') AS grammar_scope
             FROM functions f LEFT JOIN function_grammars g
               ON g.function_source = f.source AND g.function_interface = f.interface
              AND g.function_name = f.name;
             CREATE VIEW mcp_v1_script_key_audits AS
             SELECT 'BUILT-IN'::TEXT AS function_source, 'WIFI_TEST'::TEXT AS function_interface,
                    'TX_MULTI_VERIFICATION'::TEXT AS function_name, 'parameter'::TEXT AS kind,
                    'ANT'::TEXT AS name, 'line'::TEXT AS scope;
             CREATE VIEW mcp_v1_parameter_definitions AS SELECT * FROM parameter_definitions;
             CREATE VIEW mcp_v1_criteria_definitions AS SELECT * FROM criteria_definitions;
             CREATE VIEW mcp_v1_parameter_links AS SELECT * FROM parameter_links;
             CREATE VIEW mcp_v1_criteria_links AS SELECT * FROM criteria_links;
             CREATE VIEW mcp_v1_examples AS SELECT * FROM examples;",
        )?;
        let snapshot = fixture.catalog.snapshot()?;
        assert_eq!(snapshot.functions.len(), 2);
        let tx = snapshot
            .functions
            .iter()
            .find(|function| function.name == "TX_MULTI_VERIFICATION")
            .ok_or_else(|| Error::Knowledge("missing TX row".into()))?;
        assert_eq!(
            tx.audited_grammar,
            Some(AuditedGrammar {
                encoding: "named".into(),
                scope: "line".into(),
                script_keys: vec![ScriptKeyAudit {
                    criterion: false,
                    name: "ANT".into(),
                    scope: "line".into(),
                }],
            })
        );
        let ssh = snapshot
            .functions
            .iter()
            .find(|function| function.name == "SENDSTR")
            .ok_or_else(|| Error::Knowledge("missing SSH row".into()))?;
        assert_eq!(
            ssh.audited_grammar,
            Some(AuditedGrammar::default()),
            "unaudited rows must not fall back to built-in profiles"
        );
        assert_eq!(snapshot.parameter_links.len(), 1);
        assert_eq!(snapshot.examples.len(), 1);
        Ok(())
    }

    #[test]
    fn postgres_snapshot_reads_real_mcp_v1_views() -> Result<()> {
        let fixture = Fixture::new_web_contract()?;
        let mut connection = fixture.catalog.connect()?;
        connection.batch_execute(
            "INSERT INTO functions (source, interface, name, convention, created_at, updated_at)
             VALUES
                 ('DLL', 'WIFI_TEST', 'TX_MULTI_VERIFICATION', 2, 'fixture', 'fixture'),
                 ('DLL', 'WIFI_TEST', 'DUPLICATE', 2, 'fixture', 'fixture'),
                 ('DLL', 'IOT', 'DUPLICATE', 2, 'fixture', 'fixture');
             INSERT INTO function_parameters (
                 function_id, name, position, required, type, cardinality, value_pattern, created_at, updated_at
             )
             SELECT id, 'ANT', 1, 1, 'int', 'MULTIPLE', '<ant>', 'fixture', 'fixture'
             FROM functions WHERE name = 'TX_MULTI_VERIFICATION';
             INSERT INTO function_parameters (
                 function_id, name, position, required, type, cardinality, value_pattern, created_at, updated_at
             )
             SELECT id, 'ANT', 1, 1, 'int', 'MULTIPLE', '<wifi-duplicate>', 'fixture', 'fixture'
             FROM functions WHERE interface = 'WIFI_TEST' AND name = 'DUPLICATE';
             INSERT INTO function_parameters (
                 function_id, name, position, required, type, cardinality, value_pattern, created_at, updated_at
             )
             SELECT id, 'ANT', 1, 1, 'int', 'MULTIPLE', '<iot-duplicate>', 'fixture', 'fixture'
             FROM functions WHERE interface = 'IOT' AND name = 'DUPLICATE';
             INSERT INTO function_criteria (
                 function_id, name, position, required, type, cardinality, value_pattern, created_at, updated_at
             )
             SELECT id, 'POWER', 2, 0, 'double', 'SINGLE', '<power>', 'fixture', 'fixture'
             FROM functions WHERE name = 'TX_MULTI_VERIFICATION';
             INSERT INTO function_examples (function_id, script, meaning, created_at, updated_at)
             SELECT id, 'DLLWIFI_TEST|TX_MULTI_VERIFICATION', 'unique', 'fixture', 'fixture'
             FROM functions WHERE name = 'TX_MULTI_VERIFICATION';
             INSERT INTO function_examples (function_id, script, meaning, created_at, updated_at)
             SELECT id, 'DLLWIFI_TEST|DUPLICATE', 'wifi duplicate', 'fixture', 'fixture'
             FROM functions WHERE interface = 'WIFI_TEST' AND name = 'DUPLICATE';
             INSERT INTO function_examples (function_id, script, meaning, created_at, updated_at)
             SELECT id, 'DLLIOT|DUPLICATE', 'iot duplicate', 'fixture', 'fixture'
             FROM functions WHERE interface = 'IOT' AND name = 'DUPLICATE';",
        )?;

        let snapshot = fixture.catalog.snapshot()?;
        assert_eq!(snapshot.functions.len(), 3);
        assert_eq!(snapshot.parameter_definitions.len(), 2);
        assert_eq!(snapshot.criteria_definitions.len(), 1);
        assert_eq!(snapshot.parameter_links.len(), 3);
        assert_eq!(snapshot.criteria_links.len(), 1);
        assert_eq!(snapshot.examples.len(), 3);

        let tx = snapshot
            .functions
            .iter()
            .find(|function| function.name == "TX_MULTI_VERIFICATION")
            .ok_or_else(|| Error::Knowledge("missing TX row".into()))?;
        let grammar = tx
            .audited_grammar
            .as_ref()
            .ok_or_else(|| Error::Knowledge("missing audited grammar".into()))?;
        assert_eq!(grammar.encoding, "named");
        assert_eq!(grammar.scope, "line");
        assert!(
            grammar
                .script_keys
                .iter()
                .any(|audit| { !audit.criterion && audit.name == "ANT" && audit.scope == "line" })
        );
        assert!(
            snapshot
                .parameter_definitions
                .iter()
                .any(|definition| definition.name == "ANT" && definition.required)
        );
        assert_eq!(snapshot.criteria_definitions[0].name, "POWER");
        assert_eq!(
            snapshot.parameter_links[0].function_name,
            "TX_MULTI_VERIFICATION"
        );
        assert_eq!(snapshot.criteria_links[0].name, "POWER");
        assert_eq!(snapshot.examples[0].meaning, "unique");

        let unique_link_interface: String = connection
            .query_one(
                "SELECT function_interface FROM mcp_v1_parameter_links
                 WHERE function_name = 'TX_MULTI_VERIFICATION'",
                &[],
            )?
            .try_get(0)?;
        let duplicate_link_interfaces: Vec<String> = connection
            .query(
                "SELECT function_interface FROM mcp_v1_parameter_links
                 WHERE function_name = 'DUPLICATE' ORDER BY function_interface",
                &[],
            )?
            .iter()
            .map(|row| row.get(0))
            .collect();
        let unique_example_interface: String = connection
            .query_one(
                "SELECT function_interface FROM mcp_v1_examples
                 WHERE function_name = 'TX_MULTI_VERIFICATION'",
                &[],
            )?
            .try_get(0)?;
        let duplicate_example_interfaces: Vec<String> = connection
            .query(
                "SELECT function_interface FROM mcp_v1_examples
                 WHERE function_name = 'DUPLICATE' ORDER BY function_interface",
                &[],
            )?
            .iter()
            .map(|row| row.get(0))
            .collect();
        assert_eq!(unique_link_interface, "WIFI_TEST");
        assert_eq!(duplicate_link_interfaces, vec!["IOT", "WIFI_TEST"]);
        assert_eq!(unique_example_interface, "WIFI_TEST");
        assert_eq!(duplicate_example_interfaces, vec!["IOT", "WIFI_TEST"]);
        Ok(())
    }

    fn seed_exact_v2_definitions(connection: &mut Client) -> Result<()> {
        connection.batch_execute(
            "INSERT INTO functions (source, interface, name, convention, created_at, updated_at)
             VALUES
                 ('DLL', 'WIFI_TEST', 'TX_A', 2, 'fixture', 'fixture'),
                 ('DLL', 'WIFI_TEST', 'TX_B', 2, 'fixture', 'fixture'),
                 ('DLL', 'WIFI_ALT', 'TX_B', 2, 'fixture', 'fixture');
             INSERT INTO function_parameters (
                 function_id, name, position, required, type, value_pattern, created_at, updated_at
             )
             SELECT id, 'POWER', 1, 1, 'double', '<tx-a>', 'fixture', 'fixture'
             FROM functions WHERE source = 'DLL' AND interface = 'WIFI_TEST' AND name = 'TX_A';
             INSERT INTO function_parameters (
                 function_id, name, position, required, type, value_pattern, created_at, updated_at
             )
             SELECT id, 'POWER', 1, 1, 'double', '<tx-b>', 'fixture', 'fixture'
             FROM functions WHERE source = 'DLL' AND interface = 'WIFI_TEST' AND name = 'TX_B';
             INSERT INTO function_parameters (
                 function_id, name, position, required, type, value_pattern, created_at, updated_at
             )
             SELECT id, 'POWER', 2, 0, 'double', '<tx-alt>', 'fixture', 'fixture'
             FROM functions WHERE source = 'DLL' AND interface = 'WIFI_ALT' AND name = 'TX_B';
             INSERT INTO function_criteria (
                 function_id, name, position, required, type, value_pattern, created_at, updated_at
             )
             SELECT id, 'RESULT', 1, 0, 'string', '<crit-a>', 'fixture', 'fixture'
             FROM functions WHERE source = 'DLL' AND interface = 'WIFI_TEST' AND name = 'TX_A';
             INSERT INTO function_criteria (
                 function_id, name, position, required, type, value_pattern, created_at, updated_at
             )
             SELECT id, 'RESULT', 1, 0, 'string', '<crit-b>', 'fixture', 'fixture'
             FROM functions WHERE source = 'DLL' AND interface = 'WIFI_TEST' AND name = 'TX_B';",
        )?;
        Ok(())
    }

    #[test]
    fn postgres_snapshot_uses_mcp_v2_exact_definitions() -> Result<()> {
        let fixture = Fixture::new_web_contract()?;
        let mut connection = fixture.catalog.connect()?;
        seed_exact_v2_definitions(&mut connection)?;

        let snapshot = fixture.catalog.snapshot()?;
        let engine = Engine::new(snapshot);
        let schema = engine.get_function("DLLWIFI_TEST", "TX_B", None)?;
        let field = schema
            .parameters
            .iter()
            .find(|field| field.name == "POWER")
            .ok_or_else(|| Error::Knowledge("missing POWER field".into()))?;
        let definition = field
            .definition
            .as_ref()
            .ok_or_else(|| Error::Knowledge("missing POWER definition".into()))?;
        assert_eq!(definition.value_pattern, "<tx-b>");
        let criterion = schema
            .criteria
            .iter()
            .find(|field| field.name == "RESULT")
            .and_then(|field| field.definition.as_ref())
            .ok_or_else(|| Error::Knowledge("missing RESULT definition".into()))?;
        assert_eq!(criterion.value_pattern, "<crit-b>");

        let scoped = engine.get_function("DLLWIFI_TEST", "TX_B", Some("WIFI_ALT"))?;
        let scoped_field = scoped
            .parameters
            .iter()
            .find(|field| field.name == "POWER")
            .ok_or_else(|| Error::Knowledge("missing scoped POWER field".into()))?;
        assert_eq!(scoped_field.device_name, "WIFI_ALT");
        assert_eq!(scoped_field.position, Some(2));
        assert!(!scoped_field.required);
        assert_eq!(
            scoped_field
                .definition
                .as_ref()
                .map(|definition| definition.value_pattern.as_str()),
            Some("<tx-alt>")
        );
        Ok(())
    }

    fn rehearsal_error(message: impl Into<String>) -> Error {
        Error::Knowledge(message.into())
    }

    fn rehearsal_dsn(database: &str, role: Option<(&str, &str)>) -> Result<String> {
        let dsn = env::var("TEST_DATABASE_URL").map_err(|_| Error::InvalidInput {
            field: "TEST_DATABASE_URL".into(),
            message: "set this to an authorized disposable test database".into(),
        })?;
        let mut url = Url::parse(&dsn).map_err(|_| Error::InvalidInput {
            field: "TEST_DATABASE_URL".into(),
            message: "expected a PostgreSQL URL".into(),
        })?;
        url.set_path(&format!("/{database}"));
        if let Some((user, password)) = role {
            url.set_username(user)
                .map_err(|_| rehearsal_error("could not replace rehearsal role username"))?;
            url.set_password(Some(password))
                .map_err(|_| rehearsal_error("could not replace rehearsal role password"))?;
        }
        Ok(url.to_string())
    }

    fn row_json(row: &Row) -> serde_json::Value {
        let columns = row
            .columns()
            .iter()
            .map(|column| column.name().to_string())
            .collect::<Vec<_>>();
        let values = (0..row.len())
            .map(|index| {
                if let Ok(value) = row.try_get::<usize, Option<String>>(index) {
                    return serde_json::json!(value);
                }
                if let Ok(value) = row.try_get::<usize, Option<i64>>(index) {
                    return serde_json::json!(value);
                }
                if let Ok(value) = row.try_get::<usize, Option<i32>>(index) {
                    return serde_json::json!(value);
                }
                if let Ok(value) = row.try_get::<usize, Option<bool>>(index) {
                    return serde_json::json!(value);
                }
                serde_json::Value::Null
            })
            .collect::<Vec<_>>();
        serde_json::json!({"columns": columns, "values": values})
    }

    fn execute_catalog_report(
        client: &mut Client,
        path: &std::path::Path,
    ) -> Result<serde_json::Value> {
        let sql = fs::read_to_string(path)?;
        let mut sections = Vec::new();
        let mut heading = "unnumbered report section".to_string();
        let mut statement = String::new();
        for line in sql.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("\\echo") {
                heading = rest.trim().trim_matches('\'').to_string();
                continue;
            }
            if trimmed.is_empty()
                || trimmed.starts_with("\\")
                || trimmed.eq_ignore_ascii_case("BEGIN READ ONLY;")
                || trimmed.eq_ignore_ascii_case("ROLLBACK;")
            {
                continue;
            }
            statement.push_str(line);
            statement.push('\n');
            if trimmed.ends_with(';') {
                let rows = client.query(&statement, &[])?;
                let values = rows.iter().map(row_json).collect::<Vec<_>>();
                sections.push(serde_json::json!({
                    "section": heading,
                    "row_count": rows.len(),
                    "rows": values,
                }));
                statement.clear();
            }
        }
        if sections.len() != 7 {
            return Err(rehearsal_error(format!(
                "catalog report executed {} sections, expected 7",
                sections.len()
            )));
        }
        Ok(serde_json::Value::Array(sections))
    }

    fn migration_paths() -> Result<Vec<(i32, String, std::path::PathBuf)>> {
        let migration_dir =
            env::var("WEB_POSTGRES_MIGRATIONS_DIR").map_err(|_| Error::InvalidInput {
                field: "WEB_POSTGRES_MIGRATIONS_DIR".into(),
                message: "set this to the web repository's postgres_migrations directory".into(),
            })?;
        let mut migrations = Vec::new();
        for entry in fs::read_dir(&migration_dir)? {
            let entry = entry?;
            let path = entry.path();
            if !entry.file_type()?.is_file()
                || path.extension().and_then(|extension| extension.to_str()) != Some("sql")
            {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let version = name
                .split_once('_')
                .map(|(version, _)| version)
                .ok_or_else(|| rehearsal_error(format!("invalid migration filename: {name}")))?
                .parse::<i32>()
                .map_err(|error| {
                    rehearsal_error(format!("invalid migration version in {name}: {error}"))
                })?;
            migrations.push((version, name, path));
        }
        migrations.sort_by_key(|(version, _, _)| *version);
        if migrations.is_empty() {
            return Err(rehearsal_error("no PostgreSQL migration SQL files found"));
        }
        Ok(migrations)
    }

    fn run_cutover_database_rehearsal() -> Result<()> {
        let output = std::path::PathBuf::from(
            env::var_os("REHEARSAL_OUTPUT_DIR")
                .ok_or_else(|| rehearsal_error("missing REHEARSAL_OUTPUT_DIR"))?,
        );
        fs::create_dir_all(&output)?;
        let password = env::var("REHEARSAL_ROLE_PASSWORD")
            .map_err(|_| rehearsal_error("missing REHEARSAL_ROLE_PASSWORD"))?;
        let admin_dsn = rehearsal_dsn("postgres", None)?;
        let mut admin = PostgresCatalog::new(&admin_dsn)?.connect()?;
        admin.query_one("SELECT pg_advisory_lock(8675309)", &[])?;

        let database_exists = admin
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname = 'master_control_functions')",
                &[],
            )?
            .get::<usize, bool>(0);
        let role_exists = admin
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname = 'script_audit_mcp')",
                &[],
            )?
            .get::<usize, bool>(0);
        if database_exists || role_exists {
            return Err(rehearsal_error(
                "rehearsal objects already exist; refusing to mutate them",
            ));
        }

        let mut database_created = false;
        let mut role_created = false;
        let result = (|| -> Result<()> {
            admin.batch_execute("CREATE DATABASE master_control_functions")?;
            database_created = true;
            let catalog_dsn = rehearsal_dsn("master_control_functions", None)?;
            let mut catalog = PostgresCatalog::new(&catalog_dsn)?.connect()?;
            catalog.batch_execute(
                "CREATE TABLE schema_migrations (
                    version INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    applied_at TEXT NOT NULL
                )",
            )?;
            for (version, name, path) in migration_paths()? {
                catalog.batch_execute(&fs::read_to_string(path)?)?;
                catalog.execute(
                    "INSERT INTO schema_migrations (version, name, applied_at)
                     VALUES ($1, $2, 'rehearsal')",
                    &[&version, &name],
                )?;
            }

            let sql_dir = std::path::PathBuf::from(
                env::var_os("WEB_SQL_DIR").ok_or_else(|| rehearsal_error("missing WEB_SQL_DIR"))?,
            );
            let report =
                execute_catalog_report(&mut catalog, &sql_dir.join("mcp-catalog-report.sql"))?;
            fs::write(
                output.join("catalog-report.json"),
                serde_json::to_vec_pretty(&report)
                    .map_err(|error| rehearsal_error(error.to_string()))?,
            )?;

            let role_sql = fs::read_to_string(sql_dir.join("mcp-readonly-role.sql"))?
                .replace(":mcp_password", &format!("'{password}'"));
            catalog.batch_execute(&role_sql)?;
            role_created = true;

            let readonly_dsn = rehearsal_dsn(
                "master_control_functions",
                Some(("script_audit_mcp", &password)),
            )?;
            let mut readonly = PostgresCatalog::new(&readonly_dsn)?.connect()?;
            let views = [
                "mcp_v1_functions",
                "mcp_v1_parameter_definitions",
                "mcp_v1_criteria_definitions",
                "mcp_v1_parameter_links",
                "mcp_v1_criteria_links",
                "mcp_v1_examples",
                "mcp_v1_script_key_audits",
                "mcp_v2_function_parameters",
                "mcp_v2_function_criteria",
                "mcp_v2_function_examples",
            ];
            for view in views {
                readonly.query(&format!("SELECT * FROM {view} LIMIT 1"), &[])?;
            }
            let write_operations = [
                "INSERT INTO functions (source, interface, name, created_at, updated_at)
                 VALUES ('REHEARSAL', 'REHEARSAL', 'WRITE', 'x', 'x')",
                "UPDATE functions SET updated_at = 'write' WHERE source = 'REHEARSAL'",
                "DELETE FROM functions WHERE source = 'REHEARSAL'",
            ];
            for sql in write_operations {
                match readonly.execute(sql, &[]) {
                    Ok(_) => {
                        return Err(rehearsal_error(
                            "read-only role was able to write functions",
                        ));
                    }
                    Err(error) => {
                        let write_rejection = error
                            .as_db_error()
                            .map(|db_error| {
                                let code = db_error.code();
                                code == &postgres::error::SqlState::INSUFFICIENT_PRIVILEGE
                                    || code == &postgres::error::SqlState::READ_ONLY_SQL_TRANSACTION
                            })
                            .unwrap_or(false);
                        if !write_rejection {
                            return Err(rehearsal_error(format!(
                                "write probe failed for an unrelated reason: {error}"
                            )));
                        }
                    }
                }
            }
            let write_rejected = true;
            let verification = serde_json::json!({
                "role": "script_audit_mcp",
                "database": "master_control_functions",
                "select_views": views.len(),
                "write_rejected": write_rejected,
            });
            fs::write(
                output.join("role-verification.json"),
                serde_json::to_vec_pretty(&verification)
                    .map_err(|error| rehearsal_error(error.to_string()))?,
            )?;
            drop(readonly);
            drop(catalog);
            Ok(())
        })();

        if let Err(error) = result {
            let mut cleanup_errors = Vec::new();
            if database_created {
                if let Err(error) = admin.batch_execute(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
                     WHERE datname = 'master_control_functions' AND pid <> pg_backend_pid()",
                ) {
                    cleanup_errors.push(format!("terminate catalog connections: {error}"));
                }
                if let Err(error) = admin.batch_execute("DROP DATABASE master_control_functions") {
                    cleanup_errors.push(format!("drop database: {error}"));
                }
            }
            if role_created && let Err(error) = admin.batch_execute("DROP ROLE script_audit_mcp") {
                cleanup_errors.push(format!("drop role: {error}"));
            }
            let _ = admin.query_one("SELECT pg_advisory_unlock(8675309)", &[]);
            if !cleanup_errors.is_empty() {
                return Err(rehearsal_error(format!(
                    "{error}; cleanup also failed: {}",
                    cleanup_errors.join("; ")
                )));
            }
            return Err(error);
        }

        let lifecycle = serde_json::json!({
            "database_created": database_created,
            "role_created": role_created,
        });
        fs::write(
            output.join("lifecycle.json"),
            serde_json::to_vec_pretty(&lifecycle)
                .map_err(|error| rehearsal_error(error.to_string()))?,
        )?;
        let _ = admin.query_one("SELECT pg_advisory_unlock(8675309)", &[]);
        Ok(())
    }

    fn cleanup_cutover_database_rehearsal() -> Result<()> {
        let output = std::path::PathBuf::from(
            env::var_os("REHEARSAL_OUTPUT_DIR")
                .ok_or_else(|| rehearsal_error("missing REHEARSAL_OUTPUT_DIR"))?,
        );
        let lifecycle_path = output.join("lifecycle.json");
        let lifecycle: serde_json::Value = serde_json::from_slice(
            &fs::read(&lifecycle_path)
                .map_err(|error| rehearsal_error(format!("read lifecycle evidence: {error}")))?,
        )
        .map_err(|error| rehearsal_error(format!("invalid lifecycle evidence: {error}")))?;
        if lifecycle.get("database_created") != Some(&serde_json::json!(true))
            || lifecycle.get("role_created") != Some(&serde_json::json!(true))
        {
            return Err(rehearsal_error(
                "refusing cleanup without rehearsal-created lifecycle evidence",
            ));
        }
        let admin_dsn = rehearsal_dsn("postgres", None)?;
        let mut admin = PostgresCatalog::new(&admin_dsn)?.connect()?;
        admin.batch_execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
             WHERE datname = 'master_control_functions' AND pid <> pg_backend_pid()",
        )?;
        admin.batch_execute("DROP DATABASE IF EXISTS master_control_functions")?;
        admin.batch_execute("DROP ROLE IF EXISTS script_audit_mcp")?;
        fs::remove_file(lifecycle_path)?;
        Ok(())
    }

    #[test]
    #[ignore = "run via deploy/rehearse-cutover.py against a disposable PostgreSQL cluster"]
    fn postgres_cutover_rehearsal_exact_artifacts() -> Result<()> {
        for key in [
            "TEST_DATABASE_URL",
            "WEB_POSTGRES_MIGRATIONS_DIR",
            "WEB_SQL_DIR",
            "REHEARSAL_OUTPUT_DIR",
            "REHEARSAL_ROLE_PASSWORD",
        ] {
            if env::var_os(key).is_none() {
                return Err(Error::InvalidInput {
                    field: key.into(),
                    message: "run this test through deploy/rehearse-cutover.py".into(),
                });
            }
        }
        run_cutover_database_rehearsal()
    }

    #[test]
    #[ignore = "run via deploy/rehearse-cutover.py after MCP evidence collection"]
    fn postgres_cutover_rehearsal_cleanup() -> Result<()> {
        for key in ["TEST_DATABASE_URL", "REHEARSAL_OUTPUT_DIR"] {
            if env::var_os(key).is_none() {
                return Err(Error::InvalidInput {
                    field: key.into(),
                    message: "run this test through deploy/rehearse-cutover.py".into(),
                });
            }
        }
        cleanup_cutover_database_rehearsal()
    }

    #[test]
    #[cfg(feature = "mcp")]
    #[ignore = "run via deploy/mcp-parity.py against a disposable test database"]
    fn postgres_readiness_matches_engine_function_readiness() -> Result<()> {
        let binary = env::var_os("WEB_API_BINARY").ok_or_else(|| Error::InvalidInput {
            field: "WEB_API_BINARY".into(),
            message: "run this test through deploy/mcp-parity.py".into(),
        })?;
        let fixture = Fixture::new_web_contract()?;
        let mut connection = fixture.catalog.connect()?;
        connection.batch_execute(
            "INSERT INTO functions (source, interface, name, convention, created_at, updated_at)
             VALUES
                 ('DLL', 'WIFI_TEST', 'TX_MULTI_VERIFICATION', 2, 'fixture', 'fixture'),
                 ('DLL', 'WIFI_TEST', 'RX_VERIFY_PER', 2, 'fixture', 'fixture'),
                 ('DLL', 'WIFI_TEST', 'NOT_AUDITED', 2, 'fixture', 'fixture'),
                 ('DLL', 'WIFI_TEST', 'DUPLICATE', 2, 'fixture', 'fixture'),
                 ('DLL', 'IOT', 'DUPLICATE', 2, 'fixture', 'fixture');",
        )?;
        seed_exact_v2_definitions(&mut connection)?;
        let api = WebApi::start(&binary, &fixture.web_database_url()?)?;
        let readiness = api.readiness()?;
        let items = readiness
            .get("items")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| Error::Knowledge("readiness response has no items array".into()))?;
        let mut web_status = BTreeMap::new();
        for item in items {
            let source = item
                .get("source")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| Error::Knowledge("readiness item has no source".into()))?;
            let interface = item
                .get("interface")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| Error::Knowledge("readiness item has no interface".into()))?;
            let name = item
                .get("name")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| Error::Knowledge("readiness item has no name".into()))?;
            let status = item
                .get("status")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| Error::Knowledge("readiness item has no status".into()))?;
            web_status.insert(
                (source.to_string(), interface.to_string(), name.to_string()),
                status.to_string(),
            );
        }

        let engine = crate::Engine::new(fixture.catalog.snapshot()?);
        let exact = engine.get_function("DLLWIFI_TEST", "TX_B", None)?;
        let power = exact
            .parameters
            .iter()
            .find(|field| field.name == "POWER")
            .and_then(|field| field.definition.as_ref())
            .ok_or_else(|| Error::Knowledge("missing exact POWER definition".into()))?;
        assert_eq!(power.value_pattern, "<tx-b>");
        let result = exact
            .criteria
            .iter()
            .find(|field| field.name == "RESULT")
            .and_then(|field| field.definition.as_ref())
            .ok_or_else(|| Error::Knowledge("missing exact RESULT definition".into()))?;
        assert_eq!(result.value_pattern, "<crit-b>");
        let scoped = engine.get_function("DLLWIFI_TEST", "TX_B", Some("WIFI_ALT"))?;
        let scoped_power = scoped
            .parameters
            .iter()
            .find(|field| field.name == "POWER")
            .ok_or_else(|| Error::Knowledge("missing scoped POWER field".into()))?;
        assert_eq!(scoped_power.device_name, "WIFI_ALT");
        assert_eq!(scoped_power.position, Some(2));
        assert!(!scoped_power.required);
        assert_eq!(
            scoped_power
                .definition
                .as_ref()
                .map(|definition| definition.value_pattern.as_str()),
            Some("<tx-alt>")
        );
        let revision_before = engine.catalog_info()?.revision;
        connection.batch_execute(
            "INSERT INTO devices (name, source, description, created_at, updated_at)
             VALUES ('WIFI_TEST', 'DLL', 'Fixture radio', 'fixture', 'fixture'),
                    ('IOT', 'DLL', NULL, 'fixture', 'fixture')
             ON CONFLICT (name) DO UPDATE
             SET source = EXCLUDED.source, description = EXCLUDED.description",
        )?;
        assert_eq!(
            fixture
                .catalog
                .function_directory("DLLWIFI_TEST", None)?
                .device_description
                .as_deref(),
            Some("Fixture radio")
        );
        assert!(
            fixture
                .catalog
                .function_directory("DLLIOT", None)?
                .device_description
                .is_none()
        );
        let mut mcp_count = 0;
        for (source, interface) in fixture.catalog.interfaces()? {
            let device = crate::devices::script_device(&source, &interface);
            let directory = fixture.catalog.function_directory(&device, None)?;
            for entry in directory.functions {
                let key = (
                    source.clone(),
                    interface.clone(),
                    entry.function_name.clone(),
                );
                let status = web_status
                    .get(&key)
                    .ok_or_else(|| Error::Knowledge(format!("web is missing Function {key:?}")))?;
                let snapshot = fixture
                    .catalog
                    .function_snapshot_without_examples(&device, &entry.function_name)?;
                let result = crate::Engine::new(snapshot).function_readiness(
                    &device,
                    &entry.function_name,
                    None,
                )?;
                assert_eq!(serde_json::json!(result.status), status.as_str(), "{key:?}");
                mcp_count += 1;
            }
        }
        assert_eq!(mcp_count, web_status.len());
        assert_eq!(
            web_status.get(&(
                "DLL".to_string(),
                "WIFI_TEST".to_string(),
                "TX_MULTI_VERIFICATION".to_string(),
            )),
            Some(&"ready".to_string())
        );
        assert_eq!(
            web_status.get(&(
                "DLL".to_string(),
                "WIFI_TEST".to_string(),
                "RX_VERIFY_PER".to_string(),
            )),
            Some(&"bundle_ready".to_string())
        );
        let tx_a = items
            .iter()
            .find(|item| {
                item.get("source").and_then(serde_json::Value::as_str) == Some("DLL")
                    && item.get("interface").and_then(serde_json::Value::as_str)
                        == Some("WIFI_TEST")
                    && item.get("name").and_then(serde_json::Value::as_str) == Some("TX_A")
            })
            .ok_or_else(|| Error::Knowledge("readiness response is missing TX_A".into()))?;
        for (field, expected) in [
            ("parameter_count", 1),
            ("criteria_count", 1),
            ("unaudited_line_key_count", 2),
            ("unaudited_bundle_key_count", 2),
        ] {
            assert_eq!(
                tx_a.get(field).and_then(serde_json::Value::as_i64),
                Some(expected),
                "TX_A readiness field {field}"
            );
        }

        connection.batch_execute(
            "UPDATE function_parameters
             SET value_pattern = '<tx-b-changed>'
             WHERE name = 'POWER'
               AND function_id = (
                   SELECT id FROM functions
                   WHERE source = 'DLL' AND interface = 'WIFI_TEST' AND name = 'TX_B'
               );",
        )?;
        let revision_after = crate::Engine::new(fixture.catalog.snapshot()?)
            .catalog_info()?
            .revision;
        assert_ne!(revision_before, revision_after);
        Ok(())
    }

    const TROUBLESHOOTING_GUIDES: &str = "
        INSERT INTO troubleshooting_guides
            (title, category, device_name, function_name, created_at, updated_at, scope_tags)
        VALUES ('Fixture tagged', 'measurement', 'WIFI_TEST', 'TX_MULTI_VERIFICATION',
                'fixture', 'fixture',
                '{\"device_names\":[\"WIFI_TEST\",\"BT_TEST\"],\"function_names\":[\"TX_MULTI_VERIFICATION\",\"RX_VERIFY\"],\"category_keys\":[\"measurement\",\"production\"]}'),
               ('Fixture legacy', 'execution', '', 'MAIN_FLOW', 'fixture', 'fixture', '{}');
        INSERT INTO troubleshooting_steps (guide_id, position, title, instruction)
        SELECT id, 2, 'Second', 'Do the second thing' FROM troubleshooting_guides
        WHERE title = 'Fixture tagged';
        INSERT INTO troubleshooting_steps (guide_id, position, title, instruction)
        SELECT id, 1, 'First', 'Do the first thing' FROM troubleshooting_guides
        WHERE title = 'Fixture tagged';
        INSERT INTO troubleshooting_projects (key, label, sort_order)
        VALUES ('beta', 'Beta', 9001), ('alpha', 'Alpha', 9002);
        INSERT INTO troubleshooting_guide_projects (guide_id, project_key)
        SELECT id, key FROM troubleshooting_guides, troubleshooting_projects
        WHERE title = 'Fixture tagged' AND key IN ('alpha', 'beta');
        INSERT INTO troubleshooting_feedback (guide_id, helpful, created_at)
        SELECT id, helpful, 'fixture' FROM troubleshooting_guides,
               (VALUES (TRUE), (TRUE), (FALSE)) AS votes(helpful)
        WHERE title = 'Fixture tagged';";

    const DROP_TROUBLESHOOTING_V2: &str = "
        DROP VIEW IF EXISTS mcp_v2_troubleshooting_guides, mcp_v2_troubleshooting_steps,
            mcp_v2_troubleshooting_categories, mcp_v2_troubleshooting_projects";

    fn guide<'a>(
        library: &'a crate::troubleshooting::Library,
        title: &str,
    ) -> &'a crate::troubleshooting::Guide {
        library
            .guides
            .iter()
            .find(|guide| guide.title == title)
            .unwrap_or_else(|| panic!("guide {title} missing"))
    }

    #[test]
    fn troubleshooting_reads_v2_views_with_scope_projects_and_feedback() -> Result<()> {
        use crate::troubleshooting::Contract;
        let fixture = Fixture::new_web_contract()?;
        let mut connection = fixture.catalog.connect()?;
        let has_v2: bool = connection
            .query_one(
                "SELECT to_regclass('mcp_v2_troubleshooting_guides') IS NOT NULL",
                &[],
            )?
            .try_get(0)?;
        if !has_v2 {
            eprintln!("skipped: WEB_POSTGRES_MIGRATIONS_DIR has no migration 0021");
            return Ok(());
        }
        connection.batch_execute(TROUBLESHOOTING_GUIDES)?;

        let library = fixture.catalog.troubleshooting()?;

        assert_eq!(library.contract, Contract::V2);
        let tagged = guide(&library, "Fixture tagged");
        assert_eq!(tagged.device_names, ["WIFI_TEST", "BT_TEST"]);
        assert_eq!(
            tagged.function_names,
            ["TX_MULTI_VERIFICATION", "RX_VERIFY"]
        );
        assert_eq!(tagged.category_keys, ["measurement", "production"]);
        assert_eq!(tagged.project_keys, ["alpha", "beta"]);
        assert_eq!(tagged.helpful_count, Some(2));
        assert_eq!(tagged.not_helpful_count, Some(1));
        let legacy = guide(&library, "Fixture legacy");
        assert_eq!(legacy.device_names, [""]);
        assert_eq!(legacy.function_names, ["MAIN_FLOW"]);
        assert_eq!(legacy.category_keys, ["execution"]);
        assert!(legacy.project_keys.is_empty());
        assert_eq!(legacy.helpful_count, Some(0));
        let steps = library
            .steps
            .iter()
            .filter(|step| step.guide_id == tagged.id)
            .map(|step| (step.position, step.title.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(steps, [(1, "First"), (2, "Second")]);
        assert!(!library.categories.is_empty());
        assert!(
            library
                .categories
                .windows(2)
                .all(|pair| pair[0].sort_order <= pair[1].sort_order)
        );
        assert!(
            library
                .projects
                .iter()
                .any(|project| project.key == "alpha" && project.label == "Alpha")
        );
        assert!(
            library
                .guides
                .windows(2)
                .all(|pair| pair[0].id < pair[1].id)
        );
        Ok(())
    }

    #[test]
    fn troubleshooting_falls_back_to_v1_views() -> Result<()> {
        use crate::troubleshooting::Contract;
        let fixture = Fixture::new_web_contract()?;
        let mut connection = fixture.catalog.connect()?;
        connection.batch_execute(TROUBLESHOOTING_GUIDES)?;
        connection.batch_execute(DROP_TROUBLESHOOTING_V2)?;

        let library = fixture.catalog.troubleshooting()?;

        assert_eq!(library.contract, Contract::V1);
        let tagged = guide(&library, "Fixture tagged");
        assert_eq!(tagged.device_names, ["WIFI_TEST"]);
        assert_eq!(tagged.function_names, ["TX_MULTI_VERIFICATION"]);
        assert_eq!(tagged.category_keys, ["measurement"]);
        assert!(tagged.project_keys.is_empty());
        assert_eq!(tagged.helpful_count, None);
        assert_eq!(tagged.not_helpful_count, None);
        assert_eq!(
            library
                .steps
                .iter()
                .filter(|step| step.guide_id == tagged.id)
                .count(),
            2
        );
        assert!(library.categories.is_empty());
        assert!(library.projects.is_empty());
        Ok(())
    }

    #[test]
    fn reads_reuse_a_connection_and_replace_a_dead_one() -> Result<()> {
        let fixture = Fixture::new()?;
        let backend = |catalog: &PostgresCatalog| -> Result<i32> {
            Ok(catalog
                .checkout()?
                .query_one("SELECT pg_backend_pid()", &[])?
                .try_get(0)?)
        };
        fixture.catalog.interfaces()?;
        let first = backend(&fixture.catalog)?;
        fixture.catalog.interfaces()?;
        assert_eq!(backend(&fixture.catalog.clone())?, first);

        fixture
            .catalog
            .connect()?
            .execute("SELECT pg_terminate_backend($1)", &[&first])?;
        fixture.catalog.interfaces()?;
        assert_ne!(backend(&fixture.catalog)?, first);
        Ok(())
    }

    #[test]
    fn dropping_a_catalog_with_idle_connections_inside_a_runtime_does_not_panic() -> Result<()> {
        let fixture = Fixture::new()?;
        let catalog = PostgresCatalog {
            idle: Arc::default(),
            ..fixture.catalog.clone()
        };
        catalog.interfaces()?;
        assert_eq!(catalog.idle.lock().len(), 1);
        tokio::runtime::Builder::new_current_thread()
            .build()?
            .block_on(async move { drop(catalog) });
        Ok(())
    }

    #[test]
    fn troubleshooting_ignores_an_incomplete_view_set() -> Result<()> {
        use crate::troubleshooting::Contract;
        let fixture = Fixture::new_web_contract()?;
        let mut connection = fixture.catalog.connect()?;
        connection.batch_execute("DROP VIEW mcp_v2_troubleshooting_projects")?;

        assert_eq!(fixture.catalog.troubleshooting()?.contract, Contract::V1);

        connection.batch_execute("DROP VIEW mcp_v1_troubleshooting_steps")?;
        let code = fixture.catalog.troubleshooting().err().map(|e| e.code());

        assert_eq!(code, Some("troubleshooting_unavailable"));
        Ok(())
    }

    #[test]
    fn troubleshooting_is_unavailable_without_views() -> Result<()> {
        let fixture = Fixture::new()?;

        let code = fixture.catalog.troubleshooting().err().map(|e| e.code());

        assert_eq!(code, Some("troubleshooting_unavailable"));
        Ok(())
    }

    #[test]
    fn troubleshooting_is_unavailable_without_select_privilege() -> Result<()> {
        let mut fixture = Fixture::new_web_contract()?;
        let role = format!("{}_reader", fixture.schema);
        fixture.admin.batch_execute(&format!(
            "CREATE ROLE {role} NOLOGIN;
             GRANT USAGE ON SCHEMA {schema} TO {role};
             GRANT SELECT ON {schema}.mcp_v1_functions TO {role};",
            schema = fixture.schema
        ))?;
        let mut limited = fixture.catalog.clone();
        limited
            .config
            .options(&format!("-c search_path={} -c role={role}", fixture.schema));

        let troubleshooting = limited.troubleshooting().map(|_| ());
        let interfaces = limited.interfaces().map(|_| ());

        fixture
            .admin
            .batch_execute(&format!("DROP OWNED BY {role}; DROP ROLE {role};"))?;
        assert_eq!(
            troubleshooting.err().map(|error| error.code()),
            Some("troubleshooting_unavailable")
        );
        interfaces?;
        Ok(())
    }

    #[test]
    fn invalid_connection_errors_do_not_echo_credentials() {
        let result = PostgresCatalog::new(
            "postgres://user:do-not-echo@localhost/catalog?sslmode=unexpected",
        );
        let Err(error) = result else {
            panic!("invalid TLS mode was accepted");
        };
        assert!(!error.to_string().contains("do-not-echo"));
    }
}
