use rustlan_common::{AppConfig, TlsTermination};

mod relay;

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
    if config.security.tls_termination == TlsTermination::Application {
        eprintln!("TLS termination inside this server is not wired yet; use tls_termination = 'disabled' or 'reverse_proxy'.");
        std::process::exit(2);
    }
    println!("RustLAN server config: {}", path.display());
    match relay::run(config).await {
        Ok(()) => {}
        Err(error) => {
            eprintln!("RustLAN relay failed: {error}");
            std::process::exit(1);
        }
    }
}
