mod db;
mod relay;
mod web;

use rustlan_common::AppConfig;
use std::sync::Arc;

#[tokio::main]
async fn main() {
    let (config, path) = match AppConfig::load_or_create_default() {
        Ok(value) => value,
        Err(error) => {
            eprintln!("Failed to load RustLAN config: {error}");
            std::process::exit(2);
        }
    };
    if let Err(error) = config.security.resolve_token() {
        eprintln!("Server security configuration error: {error}");
        std::process::exit(2);
    }

    let db_path = config.server.database_path.clone().unwrap_or_else(|| "rustlan.db".to_string());
    let db = match db::Database::open(&db_path) {
        Ok(db) => Arc::new(db),
        Err(error) => {
            eprintln!("Failed to open database: {error}");
            std::process::exit(2);
        }
    };

    // Create default admin user if none exists
    let _ = db.create_user("admin", "admin", None);

    println!("RustLAN server config: {}", path.display());

    let relay_result = relay::run(config, db).await;
    if let Err(error) = relay_result {
        eprintln!("RustLAN relay failed: {error}");
        std::process::exit(1);
    }
}
