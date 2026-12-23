use axum::{
    routing::get,
    Router,
    extract::State,
    response::Html,
    Json,
};
use std::sync::Arc;

use crate::db::Database;

#[derive(Clone)]
#[allow(dead_code)]
pub struct WebState {
    pub db: Arc<Database>,
}

pub fn router(db: Arc<Database>) -> Router {
    let state = WebState { db };
    Router::new()
        .route("/", get(index))
        .route("/api/users", get(list_users))
        .with_state(state)
}

async fn index() -> Html<&'static str> {
    Html("<html><body><h1>RustLAN Admin Panel</h1><p>Coming soon.</p></body></html>")
}

async fn list_users(State(_state): State<WebState>) -> Json<serde_json::Value> {
    Json(serde_json::json!({"users": []}))
}
