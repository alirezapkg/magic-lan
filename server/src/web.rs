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

const AXUM_AUTH_CSS: &str = r##"
:root{--bg-void:#0b0a10;--bg-tome:#13111c;--bg-input:#0c0b13;--border:#2c2840;--brass:rgba(217,173,91,.42);--fg:#f1ece4;--muted:#9892ac;--dim:#5e5974;--violet:#9b7bff;--violet-deep:#5c40ba;--ice:#7cd4fd}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;background-color:var(--bg-void);background-image:radial-gradient(900px 480px at 15% -5%,rgba(92,64,186,.15) 0%,transparent 65%);color:var(--fg);font-family:Inter,"Segoe UI",system-ui,-apple-system,sans-serif;font-size:14px}
.card{position:relative;width:100%;max-width:410px;background:var(--bg-tome);border:1px solid var(--border);border-radius:14px;padding:28px;box-shadow:0 16px 40px rgba(0,0,0,.45)}
.card::before,.card::after{content:"";position:absolute;width:12px;height:12px;pointer-events:none}
.card::before{top:6px;left:6px;border-top:1.5px solid var(--brass);border-left:1.5px solid var(--brass);border-top-left-radius:4px}
.card::after{bottom:6px;right:6px;border-bottom:1.5px solid var(--brass);border-right:1.5px solid var(--brass);border-bottom-right-radius:4px}
.brand{display:flex;align-items:center;gap:12px;margin-bottom:20px}
.title{display:flex;align-items:center;gap:8px;font-weight:800;font-size:15px;letter-spacing:.08em}
.tag{font-size:9.5px;font-weight:700;letter-spacing:.08em;padding:2px 6px;border-radius:5px;background:rgba(155,123,255,.14);border:1px solid rgba(155,123,255,.35);color:var(--violet);white-space:nowrap}
.sub{font-size:11px;color:var(--dim);letter-spacing:.06em;text-transform:uppercase;margin-top:2px}
h1{margin:0 0 4px;font-size:20px;font-weight:700}
p{margin:0 0 20px;color:var(--muted);font-size:13px}
label{display:block;font-size:10.5px;font-weight:700;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);margin-bottom:6px}
.field{margin-bottom:14px}
input{width:100%;padding:9px 11px;border-radius:8px;border:1px solid var(--border);background:var(--bg-input);color:var(--fg);font-size:13.5px;outline:none}
input:focus{border-color:var(--violet);box-shadow:0 0 0 2px rgba(155,123,255,.16)}
button{width:100%;margin-top:6px;padding:10px 16px;border-radius:8px;border:1px solid rgba(155,123,255,.45);background:linear-gradient(180deg,#7455dc 0%,var(--violet-deep) 100%);color:var(--fg);font-size:13.5px;font-weight:600;cursor:pointer}
button:hover{filter:brightness(1.1)}
a{color:var(--ice);text-decoration:none}
a:hover{text-decoration:underline}
"##;

const CRYSTAL_LOGO_SVG: &str = r##"<svg width="34" height="34" viewBox="0 0 40 40" fill="none" aria-hidden="true"><circle cx="20" cy="20" r="18" stroke="#d9ad5b" stroke-opacity="0.48" stroke-width="1"/><polygon points="20,5 30,13 27,29 20,35 13,29 10,13" fill="#5c40ba" fill-opacity="0.45" stroke="#9b7bff" stroke-width="1.3"/><polygon points="20,5 30,13 20,18 10,13" fill="#9b7bff" fill-opacity="0.42"/><polygon points="20,18 30,13 27,29 20,35" fill="#7cd4fd" fill-opacity="0.18"/><line x1="20" y1="5" x2="20" y2="35" stroke="#f1ece4" stroke-opacity="0.35" stroke-width="0.9"/></svg>"##;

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
    let html = format!(
        r##"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Setup · MagicLAN</title><style>{css}</style></head><body><div class="card"><div class="brand">{logo}<div><div class="title">MAGICLAN <span class="tag">INITIALIZE</span></div><div class="sub">First-Time Setup</div></div></div><h1>Create Admin Account</h1><p>Set up the primary administrator account for this relay.</p><form method="POST" action="/setup"><div class="field"><label>Username</label><input name="username" placeholder="admin" required autofocus></div><div class="field"><label>Password</label><input name="password" type="password" placeholder="••••••••" required></div><button type="submit">Create Admin</button></form></div></body></html>"##,
        css = AXUM_AUTH_CSS,
        logo = CRYSTAL_LOGO_SVG
    );
    Html(html).into_response()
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
    if let Ok(Some(id)) = state.db.authenticate_admin(&form.username, &form.password) {
        if let Ok(token) = state.db.create_admin_session(id) {
            let cookie = format!("session={}; Path=/; HttpOnly; Max-Age=604800", token);
            return ([(header::SET_COOKIE, cookie)], Redirect::to("/dashboard")).into_response();
        }
    }
    Redirect::to("/login").into_response()
}

async fn login_page() -> Html<String> {
    let html = format!(
        r##"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Login · MagicLAN</title><style>{css}</style></head><body><div class="card"><div class="brand">{logo}<div><div class="title">MAGICLAN <span class="tag">RAW UDP</span></div><div class="sub">Admin Console</div></div></div><h1>Admin Sign In</h1><p>Enter your credentials to manage the relay.</p><form method="POST" action="/login"><div class="field"><label>Username</label><input name="username" placeholder="admin" required autofocus></div><div class="field"><label>Password</label><input name="password" type="password" placeholder="••••••••" required></div><button type="submit">Sign In</button></form></div></body></html>"##,
        css = AXUM_AUTH_CSS,
        logo = CRYSTAL_LOGO_SVG
    );
    Html(html)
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
            let html = format!(
                r##"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Dashboard · MagicLAN</title><style>{css}</style></head><body><div class="card"><div class="brand">{logo}<div><div class="title">MAGICLAN <span class="tag">RAW UDP</span></div><div class="sub">Admin Console</div></div></div><h1>Dashboard</h1><p>Welcome to the MagicLAN admin panel.</p><p style="margin-bottom:0"><a href="/api/users">View users (JSON)</a> &nbsp;·&nbsp; <a href="/logout">Logout</a></p></div></body></html>"##,
                css = AXUM_AUTH_CSS,
                logo = CRYSTAL_LOGO_SVG
            );
            return Html(html).into_response();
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