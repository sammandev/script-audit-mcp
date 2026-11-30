//! Serves the MCP tools over stdio backed by a SQLite catalog.
//! `cargo run --features legacy-sqlite --example sqlite_stdio` with `SQLITE_DB`
//! set to the catalog file.

#[cfg(all(feature = "mcp", feature = "legacy-sqlite"))]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use rmcp::{ServiceExt, transport::stdio};
    use script_audit_mcp::{mcp::McpServer, sqlite::SqliteCatalog};
    use std::sync::Arc;

    let path = std::env::var("SQLITE_DB")?;
    let catalog = Arc::new(SqliteCatalog::new(&path)?);
    let service = McpServer::new(catalog).serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}

#[cfg(not(all(feature = "mcp", feature = "legacy-sqlite")))]
fn main() {
    eprintln!("build with --features legacy-sqlite (and mcp)");
    std::process::exit(1);
}
