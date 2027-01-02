//! The database (SQLite, one file in the data folder): the fabric, every node's record, settings,
//! names people gave nodes (standalone only), and the sign-in data. Writes go through one
//! thread so that the controller never waits for the disk.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, params};
use tokio::sync::oneshot;
use tracing::{error, warn};

use mtsm_stack::controller::{Restored, Saved};
use mtsm_stack::fabric::FabricRecord;

/// Writes queued for the writer thread at most; more block the caller briefly.
pub const WRITE_QUEUE: usize = 1024;
/// The database's schema version (`PRAGMA user_version`).
pub const SCHEMA: i64 = 1;
/// The database's application id (`PRAGMA application_id`): "MTSM".
pub const APPLICATION_ID: i64 = 0x4d54_534d;

/// Where a write's result goes.
type Done = oneshot::Sender<Result<(), String>>;

enum Write {
    Fabric(u64, Vec<u8>, Done),
    DeleteFabric(u64),
    Node(u64, Vec<u8>, Done),
    DeleteNode(u64),
    Setting(String, Option<Vec<u8>>),
    Name(u64, Option<String>),
    Flush(std::sync::mpsc::Sender<()>),
}

/// The database. Cheap to clone.
#[derive(Clone)]
pub struct Db {
    tx: SyncSender<Write>,
    path: PathBuf,
    names: Arc<Mutex<HashMap<u64, String>>>,
}

/// Lets only the program's own user read a file that holds keys or passwords; makes the file when
/// it is not there. On Windows the folder's own rights decide.
pub fn keep_private(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path);
        let done = file.and_then(|f| f.set_permissions(std::fs::Permissions::from_mode(0o600)));
        if let Err(e) = done {
            warn!("{}: its rights cannot be set: {e}", path.display());
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn open(path: &Path) -> rusqlite::Result<Connection> {
    // SQLite gives its -wal and -shm files the rights of the database.
    keep_private(path);
    for beside in ["sqlite-wal", "sqlite-shm"] {
        let beside = path.with_extension(beside);
        if beside.exists() {
            keep_private(&beside);
        }
    }
    let c = Connection::open(path)?;
    c.pragma_update(None, "journal_mode", "WAL")?;
    c.pragma_update(None, "synchronous", "NORMAL")?;
    c.pragma_update(None, "foreign_keys", "ON")?;
    // A small page cache: the database is read once at start.
    c.pragma_update(None, "cache_size", -256)?;
    let version: i64 = c.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if version == 0 {
        c.execute_batch(
            "CREATE TABLE IF NOT EXISTS fabrics (network_id INTEGER PRIMARY KEY, record BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS nodes (node_id INTEGER PRIMARY KEY, record BLOB NOT NULL, updated_at INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS names (node_id INTEGER PRIMARY KEY, name TEXT NOT NULL);",
        )?;
        c.pragma_update(None, "application_id", APPLICATION_ID)?;
        c.pragma_update(None, "user_version", SCHEMA)?;
    }
    Ok(c)
}

/// Every row of a query. One that cannot be read is an error, never left out: it may be a
/// network's key.
fn rows<T, C: FromIterator<T>>(
    c: &Connection,
    sql: &str,
    row: impl FnMut(&rusqlite::Row) -> rusqlite::Result<T>,
) -> rusqlite::Result<C> {
    c.prepare(sql)?.query_map([], row)?.collect()
}

impl Db {
    /// Opens (or creates) the database and reads what the controller needs to start.
    /// Fails on a row that cannot be read.
    pub fn open(dir: &Path) -> Result<(Db, Restored), String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        let path = dir.join("mtsm.sqlite");
        let conn = open(&path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        let read = |e: rusqlite::Error| format!("{} cannot be read: {e}", path.display());
        let blob = |r: &rusqlite::Row| r.get::<_, Vec<u8>>(0);
        let mut restored = Restored::default();
        for f in
            rows::<_, Vec<_>>(&conn, "SELECT record FROM fabrics ORDER BY network_id", blob).map_err(read)?
        {
            restored
                .fabrics
                .push(FabricRecord::decode(&f).map_err(|e| format!("a stored network: {e}"))?);
        }
        restored.nodes = rows(&conn, "SELECT record FROM nodes ORDER BY node_id", blob).map_err(read)?;
        restored.settings = rows(&conn, "SELECT key, value FROM settings", |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .map_err(read)?;
        let names = rows(&conn, "SELECT node_id, name FROM names", |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get(1)?))
        })
        .map_err(read)?;
        let (tx, rx) = sync_channel(WRITE_QUEUE);
        std::thread::Builder::new()
            .name("mtsm-db".into())
            .stack_size(256 * 1024)
            .spawn(move || writer(conn, rx))
            .map_err(|e| format!("cannot start the database thread: {e}"))?;
        Ok((
            Db {
                tx,
                path,
                names: Arc::new(Mutex::new(names)),
            },
            restored,
        ))
    }

    fn send(&self, w: Write) {
        if self.tx.send(w).is_err() {
            error!("the database thread has stopped; a write was lost");
        }
    }

    pub fn setting(&self, key: &str, value: Option<Vec<u8>>) {
        self.send(Write::Setting(key.to_owned(), value));
    }

    /// The name a person gave a node (standalone).
    pub fn name(&self, node_id: u64) -> Option<String> {
        self.names
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&node_id)
            .cloned()
    }

    pub fn set_name(&self, node_id: u64, name: Option<String>) {
        {
            let mut n = self.names.lock().unwrap_or_else(|e| e.into_inner());
            match &name {
                Some(s) => {
                    n.insert(node_id, s.clone());
                }
                None => {
                    n.remove(&node_id);
                }
            }
        }
        self.send(Write::Name(node_id, name));
    }

    /// Waits until every queued write is on disk.
    pub fn flush(&self) {
        let (tx, rx) = std::sync::mpsc::channel();
        self.send(Write::Flush(tx));
        let _ = rx.recv_timeout(std::time::Duration::from_secs(10));
    }

    /// A consistent copy of the database into `to` (SQLite's VACUUM INTO), while running.
    pub fn backup_to(&self, to: &Path) -> Result<(), String> {
        self.flush();
        let conn = Connection::open(&self.path).map_err(|e| e.to_string())?;
        let _ = std::fs::remove_file(to);
        keep_private(to);
        conn.execute("VACUUM INTO ?1", params![to.to_string_lossy()])
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}

impl mtsm_stack::Storage for Db {
    fn save_fabric(&self, network_id: u64, record: &FabricRecord) -> Saved {
        let (done, saved) = oneshot::channel();
        self.send(Write::Fabric(network_id, record.encode(), done));
        saved
    }

    fn delete_fabric(&self, network_id: u64) {
        self.send(Write::DeleteFabric(network_id));
    }

    fn save_node(&self, node_id: u64, record: Vec<u8>) -> Saved {
        let (done, saved) = oneshot::channel();
        self.send(Write::Node(node_id, record, done));
        saved
    }

    fn delete_node(&self, node_id: u64) {
        self.send(Write::DeleteNode(node_id));
        self.set_name(node_id, None);
    }

    fn save_setting(&self, key: &str, value: Option<Vec<u8>>) {
        self.setting(key, value);
    }
}

fn now_s() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn writer(conn: Connection, rx: Receiver<Write>) {
    for w in rx {
        let (r, done) = match w {
            Write::Fabric(id, rec, done) => (save_fabric(&conn, id, &rec), Some(done)),
            Write::Node(id, rec, done) => (save_node(&conn, id, &rec), Some(done)),
            Write::DeleteFabric(id) => {
                let sql = "DELETE FROM fabrics WHERE network_id = ?1";
                (durable(&conn, sql, params![id as i64]), None)
            }
            Write::DeleteNode(id) => {
                let sql = "DELETE FROM nodes WHERE node_id = ?1";
                (durable(&conn, sql, params![id as i64]), None)
            }
            Write::Setting(k, Some(v)) => {
                let sql = "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = ?2";
                (durable(&conn, sql, params![k, v]), None)
            }
            Write::Setting(k, None) => {
                let sql = "DELETE FROM settings WHERE key = ?1";
                (durable(&conn, sql, params![k]), None)
            }
            Write::Name(id, Some(n)) => {
                let sql = "INSERT INTO names (node_id, name) VALUES (?1, ?2) ON CONFLICT(node_id) DO UPDATE SET name = ?2";
                (durable(&conn, sql, params![id as i64, n]), None)
            }
            Write::Name(id, None) => {
                let sql = "DELETE FROM names WHERE node_id = ?1";
                (durable(&conn, sql, params![id as i64]), None)
            }
            Write::Flush(done) => {
                let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE)");
                let _ = done.send(());
                (Ok(()), None)
            }
        };
        if let Err(e) = &r {
            warn!("database write failed: {e}");
        }
        if let Some(done) = done {
            let _ = done.send(r.map_err(|e| e.to_string()));
        }
    }
}

/// A write that is on disk when it returns, power cut or not.
fn durable(c: &Connection, sql: &str, p: impl rusqlite::Params) -> rusqlite::Result<()> {
    c.pragma_update(None, "synchronous", "FULL")?;
    c.execute(sql, p).map(|_| ())
}

fn save_fabric(c: &Connection, id: u64, record: &[u8]) -> rusqlite::Result<()> {
    durable(
        c,
        "INSERT INTO fabrics (network_id, record) VALUES (?1, ?2) ON CONFLICT(network_id) DO UPDATE SET record = ?2",
        params![id as i64, record],
    )
}

/// A node that is there already gets a new cache, which a power cut may take back; a new one is
/// on disk when this returns.
fn save_node(c: &Connection, id: u64, record: &[u8]) -> rusqlite::Result<()> {
    c.pragma_update(None, "synchronous", "NORMAL")?;
    let p = params![id as i64, record, now_s()];
    if c.execute(
        "UPDATE nodes SET record = ?2, updated_at = ?3 WHERE node_id = ?1",
        p,
    )? > 0
    {
        return Ok(());
    }
    durable(
        c,
        "INSERT INTO nodes (node_id, record, updated_at) VALUES (?1, ?2, ?3)",
        p,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_row_that_cannot_be_read_stops_the_start() {
        for (table, row) in [
            ("fabrics", "INSERT INTO fabrics VALUES (1, 5)"),
            ("nodes", "INSERT INTO nodes VALUES (1, 5, 0)"),
            ("settings", "INSERT INTO settings VALUES ('next_node_id', 5)"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (db, _) = Db::open(dir.path()).unwrap();
            db.flush();
            let c = Connection::open(dir.path().join("mtsm.sqlite")).unwrap();
            c.execute(row, []).unwrap();
            assert!(Db::open(dir.path()).is_err(), "{table}");
        }
    }

    #[test]
    fn keys_and_new_devices_are_synced_and_caches_are_not() {
        let dir = tempfile::tempdir().unwrap();
        let c = open(&dir.path().join("mtsm.sqlite")).unwrap();
        // 1: NORMAL, 2: FULL.
        let level = || {
            c.pragma_query_value(None, "synchronous", |r| r.get::<_, i64>(0))
                .unwrap()
        };
        save_node(&c, 1, &[1]).unwrap();
        assert_eq!(level(), 2);
        save_node(&c, 1, &[2]).unwrap();
        assert_eq!(level(), 1);
        save_fabric(&c, 1, &[1]).unwrap();
        assert_eq!(level(), 2);
    }

    #[tokio::test]
    async fn a_failed_write_is_told() {
        use mtsm_stack::Storage;
        let dir = tempfile::tempdir().unwrap();
        let (db, _) = Db::open(dir.path()).unwrap();
        assert_eq!(db.save_node(1, vec![1]).await.unwrap(), Ok(()));
        let c = Connection::open(dir.path().join("mtsm.sqlite")).unwrap();
        c.execute_batch("DROP TABLE nodes").unwrap();
        assert!(db.save_node(2, vec![1]).await.unwrap().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn only_the_programs_user_reads_the_keys() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mode = |name: &str| {
            let m = std::fs::metadata(dir.path().join(name)).unwrap();
            m.permissions().mode() & 0o777
        };
        let path = dir.path().join("mtsm.sqlite");
        std::fs::write(&path, "").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let (db, _) = Db::open(dir.path()).unwrap();
        db.set_name(1, Some("Lamp".into()));
        db.flush();
        db.backup_to(&dir.path().join("backup")).unwrap();
        let config = crate::config::Config::default();
        config.save(&dir.path().join("mtsm.toml")).unwrap();
        for name in ["mtsm.sqlite", "mtsm.sqlite-wal", "backup", "mtsm.toml"] {
            assert_eq!(mode(name), 0o600, "{name}");
        }
        assert!(
            Connection::open(dir.path().join("backup"))
                .unwrap()
                .query_row("SELECT name FROM names", [], |r| r.get::<_, String>(0))
                .is_ok()
        );
    }
}
