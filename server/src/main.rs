mod db;
mod relay;
mod web;

use magic_lan_common::AppConfig;
use std::sync::Arc;

#[tokio::main]
async fn main() {
    let (config, path) = match AppConfig::load_or_create_default() {
        Ok(value) => value,
        Err(error) => {
            eprintln!("Failed to load MagicLAN config: {error}");
            std::process::exit(2);
        }
    };
    if let Err(error) = config.security.resolve_token() {
        eprintln!("Server security configuration error: {error}");
        std::process::exit(2);
    }

    let db_path = config.server.database_path.clone().unwrap_or_else(|| "magic-lan.db".to_string());
    let db = match db::Database::open(&db_path) {
        Ok(db) => Arc::new(db),
        Err(error) => {
            eprintln!("Failed to open database: {error}");
            std::process::exit(2);
        }
    };

    println!("MagicLAN server config: {}", path.display());

    let relay_result = relay::run(config, db).await;
    if let Err(error) = relay_result {
        eprintln!("MagicLAN relay failed: {error}");
        std::process::exit(1);
    }
}
