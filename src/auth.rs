//! Signing in to the UI and the API: one administrator password (Argon2), set with a one-time
//! setup code from the data folder; browser sessions (a cookie and a CSRF token); API tokens
//! for programs. With `open_access` everything is allowed without signing in.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Params, Version};
use sha2::{Digest, Sha256};

use crate::storage::Db;

/// Browser sessions held at once; the oldest goes first.
pub const MAX_SESSIONS: usize = 64;
/// How long a session lasts without use.
pub const SESSION_IDLE: Duration = Duration::from_secs(8 * 3600);
/// API tokens at most.
pub const MAX_TOKENS: usize = 32;
/// Failed sign-ins before further attempts wait.
pub const FAILURES_BEFORE_DELAY: u32 = 5;
pub const FAILURE_DELAY: Duration = Duration::from_secs(30);

pub const SETTING_PASSWORD: &str = "admin_password";
pub const SETTING_TOKENS: &str = "api_tokens";
pub const COOKIE: &str = "mtsm_session";

struct Session {
    csrf: String,
    last_used: Instant,
}

/// An API token as stored: its name and the SHA-256 of its secret.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Token {
    pub name: String,
    pub hash: String,
    pub created_ms: u64,
}

pub struct Auth {
    open: bool,
    db: Db,
    password: Mutex<Option<String>>,
    sessions: Mutex<HashMap<String, Session>>,
    tokens: Mutex<Vec<Token>>,
    failures: Mutex<(u32, Option<Instant>)>,
    setup_code_path: PathBuf,
}

/// Who is asking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Caller {
    /// A browser session; non-GET requests must carry its CSRF token.
    Session { csrf: String },
    /// An API token.
    Token,
    /// Open access.
    Open,
}

/// Argon2id cost, as HomeSM's: 8 MiB, 2 passes, sized for a 1 GHz single-core hub.
const ARGON_M_KIB: u32 = 8 * 1024;
const ARGON_T: u32 = 2;
const ARGON_P: u32 = 1;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn argon() -> Option<Argon2<'static>> {
    let params = Params::new(ARGON_M_KIB, ARGON_T, ARGON_P, Some(32)).ok()?;
    Some(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// `argon2id$m=8192,t=2,p=1$<salt hex>$<hash hex>`.
fn hash_password(password: &str) -> Result<String, &'static str> {
    let salt = mtsm_crypto::rand::array::<16>();
    let mut out = [0u8; 32];
    argon()
        .ok_or("argon2")?
        .hash_password_into(password.as_bytes(), &salt, &mut out)
        .map_err(|_| "argon2")?;
    Ok(format!(
        "argon2id$m={ARGON_M_KIB},t={ARGON_T},p={ARGON_P}${}${}",
        hex(&salt),
        hex(&out)
    ))
}

fn verify_password(password: &str, stored: &str) -> bool {
    let mut it = stored.split('$');
    let (Some("argon2id"), Some(_), Some(salt), Some(hash)) = (it.next(), it.next(), it.next(), it.next())
    else {
        return false;
    };
    let (Some(salt), Some(hash)) = (crate::compat::hex_decode(salt), crate::compat::hex_decode(hash)) else {
        return false;
    };
    let Some(a) = argon() else { return false };
    let mut out = vec![0u8; hash.len()];
    if a.hash_password_into(password.as_bytes(), &salt, &mut out)
        .is_err()
    {
        return false;
    }
    same(&hex(&out), &hex(&hash))
}

fn random_token() -> String {
    let b = mtsm_crypto::rand::array::<32>();
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// Constant-time comparison of two texts.
pub fn same(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl Auth {
    pub fn new(open: bool, db: Db, data_dir: &Path, settings: &HashMap<String, Vec<u8>>) -> Auth {
        let password = settings
            .get(SETTING_PASSWORD)
            .map(|b| String::from_utf8_lossy(b).into_owned());
        let tokens = settings
            .get(SETTING_TOKENS)
            .and_then(|b| serde_json::from_slice::<Vec<Token>>(b).ok())
            .unwrap_or_default();
        let a = Auth {
            open,
            db,
            password: Mutex::new(password),
            sessions: Mutex::new(HashMap::new()),
            tokens: Mutex::new(tokens),
            failures: Mutex::new((0, None)),
            setup_code_path: data_dir.join("setup-code"),
        };
        if !open && !a.has_password() {
            a.ensure_setup_code();
        }
        a
    }

    pub fn open(&self) -> bool {
        self.open
    }

    pub fn has_password(&self) -> bool {
        self.password.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    /// Writes a setup code into the data folder (once) and logs where it is.
    fn ensure_setup_code(&self) {
        if self.setup_code_path.exists() {
            return;
        }
        let code: String = mtsm_crypto::rand::array::<8>()
            .iter()
            .map(|b| char::from(b'A' + b % 26))
            .collect();
        if std::fs::write(&self.setup_code_path, &code).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ =
                    std::fs::set_permissions(&self.setup_code_path, std::fs::Permissions::from_mode(0o600));
            }
            tracing::info!(
                "first start: the setup code to set the administrator password is in {}",
                self.setup_code_path.display()
            );
            tracing::info!("setup code: {code}");
        }
    }

    /// Sets the first password with the setup code.
    pub fn setup(&self, code: &str, password: &str) -> Result<(), &'static str> {
        if self.has_password() {
            return Err("the password is set already");
        }
        let stored =
            std::fs::read_to_string(&self.setup_code_path).map_err(|_| "no setup code; restart mtsm")?;
        if !same(stored.trim(), code.trim()) {
            self.failed();
            return Err("the setup code is wrong");
        }
        self.set_password(password)?;
        let _ = std::fs::remove_file(&self.setup_code_path);
        Ok(())
    }

    pub fn set_password(&self, password: &str) -> Result<(), &'static str> {
        if password.chars().count() < 8 {
            return Err("the password needs at least 8 characters");
        }
        let hash = hash_password(password)?;
        self.db.setting(SETTING_PASSWORD, Some(hash.as_bytes().to_vec()));
        *self.password.lock().unwrap_or_else(|e| e.into_inner()) = Some(hash);
        // Every other session ends with a new password.
        self.sessions.lock().unwrap_or_else(|e| e.into_inner()).clear();
        Ok(())
    }

    fn failed(&self) {
        let mut f = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        f.0 += 1;
        if f.0 >= FAILURES_BEFORE_DELAY {
            f.1 = Some(Instant::now() + FAILURE_DELAY);
            f.0 = 0;
        }
    }

    fn blocked(&self) -> bool {
        let f = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        f.1.is_some_and(|t| Instant::now() < t)
    }

    /// Checks the password; returns a new session `(cookie value, CSRF token)`.
    pub fn sign_in(&self, password: &str) -> Result<(String, String), &'static str> {
        if self.blocked() {
            return Err("too many failed attempts; wait half a minute");
        }
        let stored = self
            .password
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or("no password is set")?;
        let ok = verify_password(password, &stored);
        if !ok {
            self.failed();
            return Err("wrong password");
        }
        let token = random_token();
        let csrf = random_token();
        let mut s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        s.retain(|_, v| v.last_used.elapsed() < SESSION_IDLE);
        if s.len() >= MAX_SESSIONS
            && let Some(oldest) = s.iter().min_by_key(|(_, v)| v.last_used).map(|(k, _)| k.clone())
        {
            s.remove(&oldest);
        }
        s.insert(
            sha256_hex(&token),
            Session {
                csrf: csrf.clone(),
                last_used: Instant::now(),
            },
        );
        Ok((token, csrf))
    }

    pub fn sign_out(&self, cookie: &str) {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&sha256_hex(cookie));
    }

    /// Who the request comes from: a session cookie or a bearer token.
    pub fn caller(&self, cookie: Option<&str>, bearer: Option<&str>) -> Option<Caller> {
        if self.open {
            return Some(Caller::Open);
        }
        if let Some(t) = bearer {
            let h = sha256_hex(t);
            if self
                .tokens
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .any(|x| same(&x.hash, &h))
            {
                return Some(Caller::Token);
            }
            return None;
        }
        let c = cookie?;
        let mut s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let key = sha256_hex(c);
        let sess = s.get_mut(&key)?;
        if sess.last_used.elapsed() >= SESSION_IDLE {
            s.remove(&key);
            return None;
        }
        sess.last_used = Instant::now();
        Some(Caller::Session {
            csrf: sess.csrf.clone(),
        })
    }

    pub fn tokens(&self) -> Vec<Token> {
        self.tokens.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// A new API token; the secret is shown once.
    pub fn create_token(&self, name: &str) -> Result<String, &'static str> {
        let mut t = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
        if t.len() >= MAX_TOKENS {
            return Err("too many tokens");
        }
        let secret = random_token();
        let created_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        t.push(Token {
            name: name.chars().take(60).collect(),
            hash: sha256_hex(&secret),
            created_ms,
        });
        self.db.setting(SETTING_TOKENS, serde_json::to_vec(&*t).ok());
        Ok(secret)
    }

    pub fn delete_token(&self, name: &str) {
        let mut t = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
        t.retain(|x| x.name != name);
        self.db.setting(SETTING_TOKENS, serde_json::to_vec(&*t).ok());
    }
}
