use rusqlite::{Connection, params};
use std::sync::Mutex;

pub struct Database {
    conn: Mutex<Connection>,
}

#[allow(dead_code)]
impl Database {
    pub fn open(path: &str) -> Result<Self, String> {
        let conn = Connection::open(path).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                assigned_ip TEXT,
                allowed INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                ip TEXT NOT NULL,
                transport TEXT NOT NULL,
                connected_at TEXT NOT NULL DEFAULT (datetime('now')),
                disconnected_at TEXT,
                bytes_sent INTEGER NOT NULL DEFAULT 0,
                bytes_received INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY(user_id) REFERENCES users(id)
            );
            CREATE TABLE IF NOT EXISTS metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id INTEGER NOT NULL,
                rtt_ms REAL NOT NULL,
                loss_ratio REAL NOT NULL,
                recorded_at TEXT NOT NULL DEFAULT (datetime('now')),
                FOREIGN KEY(session_id) REFERENCES sessions(id)
            );"
        ).map_err(|e| e.to_string())?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    pub fn create_user(&self, username: &str, password_hash: &str, assigned_ip: Option<&str>) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "db lock poisoned".to_string())?;
        conn.execute(
            "INSERT INTO users (username, password_hash, assigned_ip) VALUES (?1, ?2, ?3)",
            params![username, password_hash, assigned_ip],
        ).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn authenticate(&self, username: &str, password: &str) -> Result<Option<(i64, Option<String>, bool)>, String> {
        use argon2::{Argon2, PasswordHash, PasswordVerifier};
        let conn = self.conn.lock().map_err(|_| "db lock poisoned".to_string())?;
        let mut stmt = conn.prepare("SELECT id, password_hash, assigned_ip, allowed FROM users WHERE username = ?1")
            .map_err(|e| e.to_string())?;
        let row = stmt.query_row(params![username], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, i64>(3)?))
        });
        match row {
            Ok((id, hash, ip, allowed)) => {
                let parsed = PasswordHash::new(&hash).map_err(|e| e.to_string())?;
                if Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok() {
                    Ok(Some((id, ip, allowed != 0)))
                } else {
                    Ok(None)
                }
            }
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn list_users(&self) -> Result<Vec<(i64, String, Option<String>, bool)>, String> {
        let conn = self.conn.lock().map_err(|_| "db lock poisoned".to_string())?;
        let mut stmt = conn.prepare("SELECT id, username, assigned_ip, allowed FROM users")
            .map_err(|e| e.to_string())?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, i64>(3)? != 0))
        }).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows { out.push(row.map_err(|e| e.to_string())?); }
        Ok(out)
    }

    pub fn record_session(&self, user_id: i64, ip: &str, transport: &str) -> Result<i64, String> {
        let conn = self.conn.lock().map_err(|_| "db lock poisoned".to_string())?;
        conn.execute(
            "INSERT INTO sessions (user_id, ip, transport) VALUES (?1, ?2, ?3)",
            params![user_id, ip, transport],
        ).map_err(|e| e.to_string())?;
        Ok(conn.last_insert_rowid())
    }

    pub fn close_session(&self, session_id: i64) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "db lock poisoned".to_string())?;
        conn.execute("UPDATE sessions SET disconnected_at = datetime('now') WHERE id = ?1", params![session_id])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn record_metric(&self, session_id: i64, rtt_ms: f64, loss_ratio: f64) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "db lock poisoned".to_string())?;
        conn.execute(
            "INSERT INTO metrics (session_id, rtt_ms, loss_ratio) VALUES (?1, ?2, ?3)",
            params![session_id, rtt_ms, loss_ratio],
        ).map_err(|e| e.to_string())?;
        Ok(())
    }
}
