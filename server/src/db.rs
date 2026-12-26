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
            );
            CREATE TABLE IF NOT EXISTS admins (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS admin_sessions (
                token TEXT PRIMARY KEY,
                admin_id INTEGER NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                expires_at TEXT NOT NULL,
                FOREIGN KEY(admin_id) REFERENCES admins(id)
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
                if Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, argon2::Params::new(256, 1, 1, None).unwrap()).verify_password(password.as_bytes(), &parsed).is_ok() {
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

    pub fn get_user(&self, id: i64) -> Result<Option<(i64, String, Option<String>, bool)>, String> {
        let conn = self.conn.lock().map_err(|_| "db lock poisoned".to_string())?;
        let mut stmt = conn.prepare("SELECT id, username, assigned_ip, allowed FROM users WHERE id = ?1")
            .map_err(|e| e.to_string())?;
        let row = stmt.query_row(rusqlite::params![id], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, i64>(3)? != 0))
        });
        match row {
            Ok(v) => Ok(Some(v)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn update_user(&self, id: i64, assigned_ip: Option<&str>, allowed: bool) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "db lock poisoned".to_string())?;
        conn.execute("UPDATE users SET assigned_ip = ?1, allowed = ?2 WHERE id = ?3",
            rusqlite::params![assigned_ip, if allowed { 1 } else { 0 }, id])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn delete_user(&self, id: i64) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "db lock poisoned".to_string())?;
        conn.execute("DELETE FROM users WHERE id = ?1", rusqlite::params![id]).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn set_user_password(&self, id: i64, password_hash: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "db lock poisoned".to_string())?;
        conn.execute("UPDATE users SET password_hash = ?1 WHERE id = ?2", rusqlite::params![password_hash, id])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_sessions(&self, limit: i64) -> Result<Vec<(i64, String, String, String, String, Option<String>)>, String> {
        let conn = self.conn.lock().map_err(|_| "db lock poisoned".to_string())?;
        let mut stmt = conn.prepare(
            "SELECT s.id, u.username, s.ip, s.transport, s.connected_at, s.disconnected_at
             FROM sessions s JOIN users u ON u.id = s.user_id
             ORDER BY s.id DESC LIMIT ?1")
            .map_err(|e| e.to_string())?;
        let rows = stmt.query_map(rusqlite::params![limit], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, Option<String>>(5)?))
        }).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows { out.push(row.map_err(|e| e.to_string())?); }
        Ok(out)
    }

    pub fn list_metrics(&self, user_id: Option<i64>, limit: i64) -> Result<Vec<(i64, i64, String, f64, f64, String)>, String> {
        let conn = self.conn.lock().map_err(|_| "db lock poisoned".to_string())?;
        let sql = if user_id.is_some() {
            "SELECT m.id, s.user_id, u.username, m.rtt_ms, m.loss_ratio, m.recorded_at
             FROM metrics m JOIN sessions s ON s.id = m.session_id JOIN users u ON u.id = s.user_id
             WHERE s.user_id = ?1 ORDER BY m.id DESC LIMIT ?2"
        } else {
            "SELECT m.id, s.user_id, u.username, m.rtt_ms, m.loss_ratio, m.recorded_at
             FROM metrics m JOIN sessions s ON s.id = m.session_id JOIN users u ON u.id = s.user_id
             ORDER BY m.id DESC LIMIT ?1"
        };
        let mut stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        if let Some(uid) = user_id {
            let rows = stmt.query_map(rusqlite::params![uid, limit], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?, r.get::<_, f64>(3)?, r.get::<_, f64>(4)?, r.get::<_, String>(5)?))
            }).map_err(|e| e.to_string())?;
            for row in rows { out.push(row.map_err(|e| e.to_string())?); }
        } else {
            let rows = stmt.query_map(rusqlite::params![limit], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?, r.get::<_, f64>(3)?, r.get::<_, f64>(4)?, r.get::<_, String>(5)?))
            }).map_err(|e| e.to_string())?;
            for row in rows { out.push(row.map_err(|e| e.to_string())?); }
        }
        Ok(out)
    }

    pub fn admin_count(&self) -> Result<i64, String> {
        let conn = self.conn.lock().map_err(|_| "db lock poisoned".to_string())?;
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM admins", [], |r| r.get(0)).map_err(|e| e.to_string())?;
        Ok(count)
    }

    pub fn create_admin(&self, username: &str, password_hash: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "db lock poisoned".to_string())?;
        conn.execute("INSERT INTO admins (username, password_hash) VALUES (?1, ?2)", params![username, password_hash])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn authenticate_admin(&self, username: &str, password: &str) -> Result<Option<i64>, String> {
        use argon2::{Argon2, PasswordHash, PasswordVerifier};
        let conn = self.conn.lock().map_err(|_| "db lock poisoned".to_string())?;
        let row = conn.query_row("SELECT id, password_hash FROM admins WHERE username = ?1", params![username], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
        });
        match row {
            Ok((id, hash)) => {
                let parsed = PasswordHash::new(&hash).map_err(|e| e.to_string())?;
                if Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, argon2::Params::new(256, 1, 1, None).unwrap()).verify_password(password.as_bytes(), &parsed).is_ok() {
                    Ok(Some(id))
                } else {
                    Ok(None)
                }
            }
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn create_admin_session(&self, admin_id: i64) -> Result<String, String> {
        let token: String = (0..32).map(|_| format!("{:x}", rand::random::<u8>())).collect();
        let conn = self.conn.lock().map_err(|_| "db lock poisoned".to_string())?;
        conn.execute(
            "INSERT INTO admin_sessions (token, admin_id, expires_at) VALUES (?1, ?2, datetime('now', '+7 days'))",
            params![token, admin_id],
        ).map_err(|e| e.to_string())?;
        Ok(token)
    }

    pub fn validate_admin_session(&self, token: &str) -> Result<bool, String> {
        let conn = self.conn.lock().map_err(|_| "db lock poisoned".to_string())?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM admin_sessions WHERE token = ?1 AND expires_at > datetime('now')",
            params![token],
            |r| r.get(0),
        ).map_err(|e| e.to_string())?;
        Ok(count > 0)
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
