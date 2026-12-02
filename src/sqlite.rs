use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use rusqlite::{Connection, OpenFlags, Row, ToSql, TransactionBehavior};

use crate::{
    Catalog, Error, Result,
    model::{Definition, Example, Function, Link, Snapshot},
};

#[derive(Clone, Debug)]
pub struct SqliteCatalog {
    path: PathBuf,
}

impl SqliteCatalog {
    pub fn new(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().canonicalize()?;
        if !path.is_file() {
            return Err(Error::InvalidInput {
                field: "db".into(),
                message: "database path must be an existing file".into(),
            });
        }
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn connect(&self) -> Result<Connection> {
        let connection = Connection::open_with_flags(
            &self.path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        connection.busy_timeout(Duration::from_secs(2))?;
        Ok(connection)
    }

    fn function_read(&self, device: &str, name: &str, examples: bool) -> Result<Snapshot> {
        let Ok((source, interface)) = crate::device_target(device) else {
            return self.read(None, examples);
        };
        let name = name.trim_end_matches(['\r', '\n']);
        if interface.contains('\0') || name.contains('\0') {
            return Ok(Snapshot::default());
        }
        self.read(
            Some((
                source.to_string(),
                interface.to_ascii_uppercase(),
                name.to_ascii_uppercase(),
            )),
            examples,
        )
    }

    fn read(
        &self,
        scope: Option<(String, String, String)>,
        read_examples: bool,
    ) -> Result<Snapshot> {
        let mut connection = self.connect()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let params: Vec<String> = scope
            .map(|(source, interface, name)| vec![source, interface, name])
            .unwrap_or_default();
        let params: Vec<&dyn ToSql> = params.iter().map(|param| param as &dyn ToSql).collect();
        let params = params.as_slice();
        // `upper` folds ASCII only in SQLite, like `eq_ignore_ascii_case`.
        let function_filter = if params.is_empty() {
            String::new()
        } else {
            " WHERE source = ?1 AND upper(interface) = ?2 AND upper(name) = ?3".to_string()
        };
        let linked = if params.is_empty() {
            String::new()
        } else {
            format!(
                " WHERE (function_source, function_name) IN (SELECT source, name FROM functions{function_filter})"
            )
        };
        // Examples tolerate a stored key whose case differs from the Function
        // row; the in-memory match in `Engine::function_examples` folds case,
        // so the SQL scope must as well or it drops the row before that check.
        let linked_examples = if params.is_empty() {
            String::new()
        } else {
            format!(
                " WHERE (upper(function_source), upper(function_name)) IN (SELECT upper(source), upper(name) FROM functions{function_filter})"
            )
        };
        let defined = |links: &str| {
            if params.is_empty() {
                String::new()
            } else {
                format!(" WHERE name IN (SELECT name FROM {links}{linked})")
            }
        };
        let functions = rows(
            &transaction,
            &format!(
                "SELECT source, interface, name, description, convention, category, execution_role, execution_phase FROM functions{function_filter} ORDER BY source, interface, name"
            ),
            params,
            |row| {
                Ok(Function {
                    source: row.get("source")?,
                    interface: row.get("interface")?,
                    name: row.get("name")?,
                    description: row.get("description")?,
                    convention: row.get("convention")?,
                    category: row.get("category")?,
                    execution_role: row.get("execution_role")?,
                    execution_phase: row.get("execution_phase")?,
                    composition_supported: false,
                    audited_grammar: None,
                })
            },
        )?;
        if !params.is_empty() && functions.is_empty() {
            transaction.commit()?;
            return Ok(Snapshot::default());
        }
        let parameter_definitions = definitions(
            &transaction,
            &format!("parameter_definitions{}", defined("parameter_links")),
            params,
        )?;
        let criteria_definitions = definitions(
            &transaction,
            &format!("criteria_definitions{}", defined("criteria_links")),
            params,
        )?;
        let parameter_links = links(&transaction, &format!("parameter_links{linked}"), params)?;
        let criteria_links = links(&transaction, &format!("criteria_links{linked}"), params)?;
        let examples = if read_examples {
            rows(
                &transaction,
                &format!(
                    "SELECT function_source, device_name, function_name, script, meaning FROM examples{linked_examples} ORDER BY id"
                ),
                params,
                |row| {
                    Ok(Example {
                        function_source: row.get("function_source")?,
                        device_name: row.get("device_name")?,
                        function_name: row.get("function_name")?,
                        script: row.get("script")?,
                        meaning: row.get("meaning")?,
                    })
                },
            )?
        } else {
            Vec::new()
        };
        transaction.commit()?;
        Ok(Snapshot {
            functions,
            parameter_definitions,
            criteria_definitions,
            parameter_links,
            criteria_links,
            examples,
            ..Snapshot::default()
        })
    }
}

impl Catalog for SqliteCatalog {
    fn snapshot(&self) -> Result<Snapshot> {
        self.read(None, true)
    }

    fn snapshot_without_examples(&self) -> Result<Snapshot> {
        self.read(None, false)
    }

    fn function_snapshot(&self, device: &str, name: &str) -> Result<Snapshot> {
        self.function_read(device, name, true)
    }

    fn function_snapshot_without_examples(&self, device: &str, name: &str) -> Result<Snapshot> {
        self.function_read(device, name, false)
    }

    fn interfaces(&self) -> Result<Vec<(String, String)>> {
        let connection = self.connect()?;
        rows(
            &connection,
            "SELECT DISTINCT source, interface FROM functions ORDER BY source, interface",
            &[],
            |row| Ok((row.get("source")?, row.get("interface")?)),
        )
    }
}

fn rows<Output>(
    connection: &Connection,
    sql: &str,
    params: &[&dyn ToSql],
    map: impl FnMut(&Row<'_>) -> rusqlite::Result<Output>,
) -> Result<Vec<Output>> {
    let mut statement = connection.prepare(sql)?;
    let values = statement
        .query_map(params, map)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(values)
}

fn definitions(
    connection: &Connection,
    table: &str,
    params: &[&dyn ToSql],
) -> Result<Vec<Definition>> {
    rows(
        connection,
        &format!(
            "SELECT name, device_name, description, type, unit, default_value, allowed_values, cardinality, value_pattern, required FROM {table} ORDER BY name, device_name"
        ),
        params,
        |row| {
            Ok(Definition {
                name: row.get("name")?,
                device_name: row.get("device_name")?,
                description: row.get("description")?,
                kind: row.get("type")?,
                unit: row.get("unit")?,
                default_value: row.get("default_value")?,
                allowed_values: row.get("allowed_values")?,
                cardinality: row.get("cardinality")?,
                value_pattern: row.get("value_pattern")?,
                required: row.get::<_, i64>("required")? != 0,
            })
        },
    )
}

fn links(connection: &Connection, table: &str, params: &[&dyn ToSql]) -> Result<Vec<Link>> {
    rows(
        connection,
        &format!(
            "SELECT name, function_source, function_name, device_name, position, required FROM {table} ORDER BY id"
        ),
        params,
        |row| {
            Ok(Link {
                name: row.get("name")?,
                function_source: row.get("function_source")?,
                function_name: row.get("function_name")?,
                device_name: row.get("device_name")?,
                position: row.get("position")?,
                required: row.get::<_, i64>("required")? != 0,
            })
        },
    )
}
