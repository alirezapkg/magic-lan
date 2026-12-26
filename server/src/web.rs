#![allow(dead_code)]
use axum::{
    routing::get,
    Router,
    extract::{State, Form},
    response::{Html, Redirect, IntoResponse},
    http::{StatusCode, header},
    Json,
};
use std::sync::Arc;
use serde::Deserialize;

use crate::db::Database;

#[derive(Clone)]
pub struct WebState {
    pub db: Arc<Database>,
}

pub fn router(db: Arc<Database>) -> Router {
    let state = WebState { db };
    Router::new()
        .route("/", get(index))
        .route("/setup", get(setup_page).post(setup_submit))
        .route("/login", get(login_page).post(login_submit))
        .route("/logout", get(logout))
        .route("/dashboard", get(dashboard))
        .route("/api/users", get(list_users).post(create_user))
        .with_state(state)
}

fn get_cookie(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    headers.get(header::COOKIE)?.to_str().ok()?
        .split(';').map(|s| s.trim()).find(|s| s.starts_with(&format!("{}=", name)))?
        .split('=').nth(1).map(|s| s.to_string())
}

async fn index(State(state): State<WebState>, headers: axum::http::HeaderMap) -> impl IntoResponse {
    if state.db.admin_count().unwrap_or(0) == 0 {
        return Redirect::to("/setup").into_response();
    }
    if let Some(token) = get_cookie(&headers, "session") {
        if state.db.validate_admin_session(&token).unwrap_or(false) {
            return Redirect::to("/dashboard").into_response();
        }
    }
    Redirect::to("/login").into_response()
}

async fn setup_page(State(state): State<WebState>) -> impl IntoResponse {
    if state.db.admin_count().unwrap_or(0) > 0 {
        return Redirect::to("/login").into_response();
    }
    Html(r#"<!DOCTYPE html><html><head><title>Setup</title>
<style>body{font-family:sans-serif;margin:2rem;background:#0d121e;color:#e9f0fc}
h1{color:#6ea0ff}input{padding:8px;margin:4px;background:#131a2a;color:#e9f0fc;border:1px solid #29364e;border-radius:4px}
button{background:#3770e1;color:#fff;border:none;padding:8px 16px;border-radius:4px;cursor:pointer}
</style></head><body>
<h1>First-time Setup</h1><p>Create the admin account.</p>
<form method="POST" action="/setup">
<input name="username" placeholder="Username" required><br>
<input name="password" type="password" placeholder="Password" required><br>
<button type="submit">Create Admin</button>
</form></body></html>"#).into_response()
}

#[derive(Deserialize)]
struct SetupForm { username: String, password: String }

async fn setup_submit(State(state): State<WebState>, Form(form): Form<SetupForm>) -> impl IntoResponse {
    if state.db.admin_count().unwrap_or(0) > 0 {
        return Redirect::to("/login").into_response();
    }
    use argon2::{Argon2, PasswordHasher};
    use argon2::password_hash::SaltString;
    let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
    let hash = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, argon2::Params::new(256, 1, 1, None).unwrap()).hash_password(form.password.as_bytes(), &salt).unwrap().to_string();
    if state.db.create_admin(&form.username, &hash).is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to create admin").into_response();
    }
    // Auto-login
    if let Ok(Some(id)) = state.db.authenticate_admin(&form.username, &form.password) {
        if let Ok(token) = state.db.create_admin_session(id) {
            let cookie = format!("session={}; Path=/; HttpOnly; Max-Age=604800", token);
            return ([(header::SET_COOKIE, cookie)], Redirect::to("/dashboard")).into_response();
        }
    }
    Redirect::to("/login").into_response()
}

async fn login_page() -> Html<&'static str> {
    Html(r#"<!DOCTYPE html><html><head><title>Login</title>
<style>body{font-family:sans-serif;margin:2rem;background:#0d121e;color:#e9f0fc}
h1{color:#6ea0ff}input{padding:8px;margin:4px;background:#131a2a;color:#e9f0fc;border:1px solid #29364e;border-radius:4px}
button{background:#3770e1;color:#fff;border:none;padding:8px 16px;border-radius:4px;cursor:pointer}
</style></head><body>
<h1>Admin Login</h1>
<form method="POST" action="/login">
<input name="username" placeholder="Username" required><br>
<input name="password" type="password" placeholder="Password" required><br>
<button type="submit">Login</button>
</form></body></html>"#)
}

#[derive(Deserialize)]
struct LoginForm { username: String, password: String }

async fn login_submit(State(state): State<WebState>, Form(form): Form<LoginForm>) -> impl IntoResponse {
    match state.db.authenticate_admin(&form.username, &form.password) {
        Ok(Some(id)) => {
            if let Ok(token) = state.db.create_admin_session(id) {
                let cookie = format!("session={}; Path=/; HttpOnly; Max-Age=604800", token);
                return ([(header::SET_COOKIE, cookie)], Redirect::to("/dashboard")).into_response();
            }
            (StatusCode::INTERNAL_SERVER_ERROR, "Session creation failed").into_response()
        }
        _ => Redirect::to("/login").into_response(),
    }
}

async fn logout(State(_state): State<WebState>) -> impl IntoResponse {
    let cookie = "session=; Path=/; HttpOnly; Max-Age=0";
    ([(header::SET_COOKIE, cookie)], Redirect::to("/login")).into_response()
}

async fn dashboard(State(state): State<WebState>, headers: axum::http::HeaderMap) -> impl IntoResponse {
    if let Some(token) = get_cookie(&headers, "session") {
        if state.db.validate_admin_session(&token).unwrap_or(false) {
            return Html(r#"<!DOCTYPE html><html><head><title>Dashboard</title>
<style>body{font-family:sans-serif;margin:2rem;background:#0d121e;color:#e9f0fc}
h1{color:#6ea0ff}a{color:#6ea0ff}</style></head><body>
<h1>Dashboard</h1><p>Welcome to MagicLAN admin panel.</p>
<p><a href="/api/users">View users (JSON)</a> | <a href="/logout">Logout</a></p>
</body></html>"#).into_response();
        }
    }
    Redirect::to("/login").into_response()
}

#[derive(serde::Deserialize)]
struct CreateUserReq {
    username: String,
    password: String,
    assigned_ip: Option<String>,
}

async fn list_users(State(state): State<WebState>) -> Json<serde_json::Value> {
    match state.db.list_users() {
        Ok(users) => {
            let arr: Vec<serde_json::Value> = users.into_iter().map(|(id, username, ip, allowed)| {
                serde_json::json!({"id": id, "username": username, "assigned_ip": ip, "allowed": allowed})
            }).collect();
            Json(serde_json::json!({"users": arr}))
        }
        Err(_) => Json(serde_json::json!({"users": []})),
    }
}

async fn create_user(State(state): State<WebState>, Json(req): Json<CreateUserReq>) -> Json<serde_json::Value> {
    use argon2::{Argon2, PasswordHasher};
    use argon2::password_hash::SaltString;
    let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
    let hash = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, argon2::Params::new(256, 1, 1, None).unwrap()).hash_password(req.password.as_bytes(), &salt).unwrap().to_string();
    match state.db.create_user(&req.username, &hash, req.assigned_ip.as_deref()) {
        Ok(()) => Json(serde_json::json!({"ok": true})),
        Err(e) => Json(serde_json::json!({"ok": false, "error": e})),
    }
}
