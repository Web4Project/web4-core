//! Local event storage in SQLite (spec 8, milestone 1).
//!
//! Every record is validated before it is stored. Raw wire bytes are kept so
//! events can be relayed unchanged; a few fields are copied into indexed columns
//! for fast queries. Reads that show events to a person ([`Store::feed`]) verify
//! the stored bytes again, so a database edited behind our back is caught.

use crate::event::{self, SignedEvent};
use crate::identity::{DeviceCert, IdentityId, Inception};
use crate::keylog::{KeyLog, Rotation};
use crate::renew::RENEW_BEFORE;
use crate::revocation::Revocation;
use crate::{Error, kind};
use rusqlite::config::DbConfig;
use rusqlite::{Connection, OptionalExtension, params};
use std::cell::{RefCell, RefMut};
use std::collections::HashMap;
use std::sync::Arc;

/// Database layout version (`PRAGMA user_version`).
///
/// Version 1 (milestone 1) databases are upgraded in place. Versions 2 and 3 were
/// never released; their key event and revocation records have an older format, so
/// they are only upgraded if they hold none.
const SCHEMA_VERSION: i64 = 4;
use std::path::{Path, PathBuf};
use web4_crypto::Hash;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS identities (
    id        BLOB PRIMARY KEY,
    inception BLOB NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS key_events (
    id       BLOB PRIMARY KEY,
    identity BLOB NOT NULL,
    seq      INTEGER NOT NULL,
    wire     BLOB NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS key_events_by_identity ON key_events (identity, seq);
CREATE TABLE IF NOT EXISTS certs (
    id          BLOB PRIMARY KEY,
    identity    BLOB NOT NULL,
    device      BLOB NOT NULL,
    valid_from  INTEGER NOT NULL,
    valid_until INTEGER NOT NULL,
    wire        BLOB NOT NULL,
    superseded  INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS certs_by_device ON certs (identity, device, valid_from);
CREATE TABLE IF NOT EXISTS revocations (
    id           BLOB PRIMARY KEY,
    identity     BLOB NOT NULL,
    device       BLOB NOT NULL,
    revoked_from INTEGER NOT NULL,
    wire         BLOB NOT NULL,
    superseded   INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS revocations_by_device
    ON revocations (identity, device, revoked_from);
CREATE TABLE IF NOT EXISTS approved_devices (
    device     BLOB PRIMARY KEY,
    auto_renew INTEGER NOT NULL DEFAULT 1,
    renewed_at INTEGER
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS events (
    id         BLOB PRIMARY KEY,
    author     BLOB NOT NULL,
    device     BLOB NOT NULL,
    seq        INTEGER NOT NULL,
    kind       INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    wire       BLOB NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS events_by_chain ON events (device, seq);
CREATE INDEX IF NOT EXISTS events_by_kind_time ON events (kind, created_at);
CREATE TABLE IF NOT EXISTS forked_devices (
    device BLOB PRIMARY KEY
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS local (
    key   TEXT PRIMARY KEY,
    value BLOB NOT NULL
) WITHOUT ROWID;
";

/// What happened to an inserted record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inserted {
    /// Stored.
    New,
    /// Already stored; nothing changed.
    Duplicate,
    /// Stored as evidence of a fork; the device is now flagged as misbehaving.
    Fork,
}

/// A post in the feed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedItem {
    /// Event id.
    pub id: Hash,
    /// Author.
    pub author: IdentityId,
    /// Claimed creation time (Unix seconds).
    pub created_at: u64,
    /// Post text (lossy UTF-8).
    pub text: String,
    /// `Ok` if the stored bytes still verify; otherwise why they were rejected.
    /// [`Error::Compromised`] means the post is validly signed, but only under
    /// identity keys that are contested (see [`KeyLog::contested`]).
    pub verified: Result<(), Error>,
}

/// One of an identity's devices, as described by its newest certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    /// Device key.
    pub device: [u8; 32],
    /// Device name.
    pub name: String,
    /// Key event the certificate was signed under.
    pub key_event_id: Hash,
    /// End of the certificate's validity (Unix seconds, exclusive).
    pub valid_until: u64,
    /// Set if the device was revoked: its events from this time on are rejected.
    pub revoked_from: Option<u64>,
    /// May it renew its certificate during a sync? `None` if it was not approved
    /// on this device (always so on a linked device).
    pub auto_renew: Option<bool>,
    /// When it last did so (Unix seconds).
    pub last_auto_renewal: Option<u64>,
}

/// The local database.
pub struct Store {
    db: Connection,
    /// Key event logs and certificates this process has already verified while
    /// inserting, so a sync of many events checks each slow post-quantum
    /// signature once, not once per event. Use [`Store::cache`] to reach it.
    verified: RefCell<Verified>,
}

/// Verification results remembered across events (bounded).
#[derive(Default)]
struct Verified {
    logs: HashMap<IdentityId, Arc<KeyLog>>,
    /// Per certificate id: `Ok(contested)`, or why it is invalid.
    certs: HashMap<Hash, Result<bool, Error>>,
    /// SQLite's `data_version` when the entries were made. It changes when
    /// another connection commits (e.g. `web4 identity rotate` while `web4 serve`
    /// is running), and the entries are then out of date.
    data_version: i64,
}

impl Verified {
    /// Upper bound on remembered entries of each kind (an ML-DSA public key with
    /// its expanded matrix is ~30 KB, so this caps the cache at a few MB).
    const MAX: usize = 128;

    fn clear(&mut self) {
        self.logs.clear();
        self.certs.clear();
    }

    /// The verified key event log of `identity`, if the identity is stored.
    fn log(&mut self, store: &Store, id: &IdentityId) -> Result<Option<Arc<KeyLog>>, Error> {
        if let Some(log) = self.logs.get(id) {
            return Ok(Some(Arc::clone(log)));
        }
        let Some(log) = store.key_log(id)?.map(Arc::new) else { return Ok(None) };
        if self.logs.len() >= Self::MAX {
            self.logs.clear();
        }
        self.logs.insert(*id, Arc::clone(&log));
        Ok(Some(log))
    }
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store").finish_non_exhaustive()
    }
}

fn sql_err(e: rusqlite::Error) -> Error {
    Error::Storage(e.to_string())
}

fn hash_col(b: Vec<u8>) -> Result<Hash, Error> {
    b.try_into().map_err(|_| Error::Storage("bad hash column".into()))
}

/// Default data directory: `$WEB4_HOME`, else `$XDG_DATA_HOME/web4`, else
/// `~/.local/share/web4`.
#[must_use]
pub fn default_dir() -> Option<PathBuf> {
    let env = |k| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    env("WEB4_HOME")
        .or_else(|| env("XDG_DATA_HOME").map(|d| d.join("web4")))
        .or_else(|| env("HOME").map(|h| h.join(".local/share/web4")))
}

impl Store {
    /// Open (or create) the database at `path`.
    pub fn open(path: &Path) -> Result<Self, Error> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| Error::Storage(e.to_string()))?;
        }
        #[cfg(unix)]
        let fresh = !path.exists();
        let db = Connection::open(path).map_err(sql_err)?;
        #[cfg(unix)]
        if fresh {
            // The database holds secret keys in milestone 1: owner-only access.
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| Error::Storage(e.to_string()))?;
        }
        Self::init(db)
    }

    /// An in-memory database (tests, temporary nodes).
    pub fn open_in_memory() -> Result<Self, Error> {
        Self::init(Connection::open_in_memory().map_err(sql_err)?)
    }

    fn init(db: Connection) -> Result<Self, Error> {
        db.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;",
        )
        .map_err(sql_err)?;
        // Don't flush the write-ahead log into the database every time a
        // connection closes. Each short `web4` command would otherwise pay for
        // resetting, syncing and deleting the log: about 230 ms per command on
        // btrfs, against about 1 ms of real work. SQLite still checkpoints
        // automatically once the log reaches 1000 pages, and crash safety is
        // unchanged (WAL with synchronous = NORMAL).
        db.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true).map_err(sql_err)?;
        let version: i64 =
            db.query_row("PRAGMA user_version", [], |r| r.get(0)).map_err(sql_err)?;
        if version == 0 {
            let tables: i64 = db
                .query_row("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'", [], |r| {
                    r.get(0)
                })
                .map_err(sql_err)?;
            if tables > 0 {
                return Err(Error::Storage(
                    "database is from a pre-release format; move it away and run `web4 init`"
                        .into(),
                ));
            }
            // One transaction: one sync instead of one per table.
            db.execute_batch(&format!(
                "BEGIN; {SCHEMA} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
            ))
            .map_err(sql_err)?;
        } else if (1..SCHEMA_VERSION).contains(&version) {
            db.execute_batch("BEGIN IMMEDIATE").map_err(sql_err)?;
            if let Err(e) = Self::upgrade(&db) {
                let _ = db.execute_batch("ROLLBACK");
                return Err(e);
            }
            db.execute_batch("COMMIT").map_err(sql_err)?;
        } else if version != SCHEMA_VERSION {
            return Err(Error::Storage(format!(
                "database format {version} is not supported (expected {SCHEMA_VERSION})"
            )));
        }
        Ok(Self { db, verified: RefCell::default() })
    }

    /// Bring an older database to the current layout, inside a transaction.
    fn upgrade(db: &Connection) -> Result<(), Error> {
        // Read again: another process may have upgraded it in the meantime.
        let version: i64 =
            db.query_row("PRAGMA user_version", [], |r| r.get(0)).map_err(sql_err)?;
        if version >= SCHEMA_VERSION {
            return Ok(());
        }
        for (table, since) in [("key_events", 2), ("revocations", 3)] {
            if version < since {
                continue;
            }
            let used: bool = db
                .query_row(&format!("SELECT EXISTS (SELECT 1 FROM {table})"), [], |r| r.get(0))
                .map_err(sql_err)?;
            if used {
                return Err(Error::Storage(
                    "database has key rotations or revocations in a pre-release format; \
                     move it away and start again"
                        .into(),
                ));
            }
            db.execute_batch(&format!("DROP TABLE {table}")).map_err(sql_err)?;
        }
        db.execute_batch(&format!(
            "ALTER TABLE certs ADD COLUMN superseded INTEGER NOT NULL DEFAULT 0;
             {SCHEMA} PRAGMA user_version = {SCHEMA_VERSION};"
        ))
        .map_err(sql_err)
    }

    /// Run `work` inside a savepoint, so its writes happen together or not at all.
    /// Unlike [`Self::transaction`] this can be nested.
    fn savepoint(&self, work: impl FnOnce() -> Result<(), Error>) -> Result<(), Error> {
        self.db.execute_batch("SAVEPOINT atomic").map_err(sql_err)?;
        let result = work();
        if result.is_err() {
            let _ = self.db.execute_batch("ROLLBACK TO atomic");
        }
        self.db.execute_batch("RELEASE atomic").map_err(sql_err)?;
        result
    }

    /// The verification cache, emptied first if another process changed the
    /// database since it was filled.
    fn cache(&self) -> Result<RefMut<'_, Verified>, Error> {
        let now: i64 = self
            .db
            .prepare_cached("PRAGMA data_version")
            .map_err(sql_err)?
            .query_row([], |r| r.get(0))
            .map_err(sql_err)?;
        let mut cache = self.verified.borrow_mut();
        if cache.data_version != now {
            cache.clear();
            cache.data_version = now;
        }
        Ok(cache)
    }

    /// Run `work` so that either all of its changes are stored or none are.
    pub fn transaction<T>(&self, work: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
        self.db.execute_batch("BEGIN IMMEDIATE").map_err(sql_err)?;
        let result = work().and_then(|v| {
            self.db.execute_batch("COMMIT").map_err(sql_err)?;
            Ok(v)
        });
        if result.is_err() {
            let _ = self.db.execute_batch("ROLLBACK");
            self.verified.borrow_mut().clear();
        }
        result
    }

    // -- identities and certificates ---------------------------------------

    /// Store an inception record after verifying it.
    pub fn insert_inception(&self, wire: &[u8]) -> Result<Inserted, Error> {
        let inc = Inception::decode(wire)?;
        let n = self
            .db
            .prepare_cached("INSERT OR IGNORE INTO identities (id, inception) VALUES (?1, ?2)")
            .map_err(sql_err)?
            .execute(params![&inc.id().0[..], wire])
            .map_err(sql_err)?;
        Ok(if n == 0 { Inserted::Duplicate } else { Inserted::New })
    }

    /// The inception record of `identity`, if known.
    pub fn inception(&self, identity: &IdentityId) -> Result<Option<Inception>, Error> {
        self.inception_wire(identity)?.map(|w| Inception::decode(&w)).transpose()
    }

    /// Raw inception record of `identity`, if known.
    pub fn inception_wire(&self, identity: &IdentityId) -> Result<Option<Vec<u8>>, Error> {
        self.db
            .prepare_cached("SELECT inception FROM identities WHERE id = ?1")
            .map_err(sql_err)?
            .query_row([&identity.0[..]], |r| r.get(0))
            .optional()
            .map_err(sql_err)
    }

    /// Store a rotation record after verifying it against the identity's key event
    /// log. The identity and the key event it follows must already be stored.
    ///
    /// [`Inserted::Fork`] means another valid key event holds the same `seq`:
    /// both are kept and the identity is compromised from now on.
    pub fn insert_rotation(&self, wire: &[u8]) -> Result<Inserted, Error> {
        let rotation = Rotation::decode(wire)?;
        let known: bool = self
            .db
            .prepare_cached("SELECT EXISTS (SELECT 1 FROM key_events WHERE id = ?1)")
            .map_err(sql_err)?
            .query_row([&rotation.id()[..]], |r| r.get(0))
            .map_err(sql_err)?;
        if known {
            return Ok(Inserted::Duplicate);
        }
        let identity = *rotation.identity();
        let (id, seq, prev) = (*rotation.id(), rotation.seq(), *rotation.prev());
        let mut log = self.key_log(&identity)?.ok_or(Error::Missing("identity of key event"))?;
        log.add(rotation)?;
        self.savepoint(|| {
            self.db
                .prepare_cached(
                    "INSERT OR IGNORE INTO key_events (id, identity, seq, wire)
                     VALUES (?1, ?2, ?3, ?4)",
                )
                .map_err(sql_err)?
                .execute(params![&id[..], &identity.0[..], to_i64(seq)?, wire])
                .map_err(sql_err)?;
            self.mark_superseded(&log, &prev)
        })?;
        // What was verified against the old log may no longer hold.
        self.verified.borrow_mut().clear();
        let fork = log.events().filter(|e| e.seq == seq).count() > 1;
        Ok(if fork { Inserted::Fork } else { Inserted::New })
    }

    /// `key_event` has (another) rotation after it: mark the certificates and
    /// revocations signed with its keys too late to count. They are kept, because
    /// a fork can move the time they are compared with (see
    /// [`KeyLog::replaced_at`]).
    fn mark_superseded(&self, log: &KeyLog, key_event: &Hash) -> Result<(), Error> {
        /// From a record's wire form: is it void? `None` if other keys signed it.
        type Judge<'a> = dyn Fn(&[u8]) -> Result<Option<bool>, Error> + 'a;
        let late = |signed_by: &Hash, time| {
            (signed_by == key_event).then(|| log.check_not_superseded(key_event, time).is_err())
        };
        let mark = |table, judge: &Judge| {
            let mut st = self
                .db
                .prepare_cached(&format!("SELECT id, wire FROM {table} WHERE identity = ?1"))
                .map_err(sql_err)?;
            let rows = st
                .query_map([&log.id().0[..]], |r| {
                    Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
                })
                .map_err(sql_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(sql_err)?;
            let mut update = self
                .db
                .prepare_cached(&format!("UPDATE {table} SET superseded = ?2 WHERE id = ?1"))
                .map_err(sql_err)?;
            for (id, wire) in rows {
                if let Some(late) = judge(&wire)? {
                    update.execute(params![id, late]).map_err(sql_err)?;
                }
            }
            Ok(())
        };
        mark("certs", &|w| {
            let c = DeviceCert::decode(w)?;
            Ok(late(&c.key_event_id, c.valid_from))
        })?;
        mark("revocations", &|w| {
            let r = Revocation::decode(w)?;
            Ok(late(&r.key_event_id, r.created_at))
        })
    }

    /// Raw rotation records of `identity`, in an order they can be applied in.
    pub fn rotation_wires(&self, identity: &IdentityId) -> Result<Vec<Vec<u8>>, Error> {
        let mut st = self
            .db
            .prepare_cached("SELECT wire FROM key_events WHERE identity = ?1 ORDER BY seq, id")
            .map_err(sql_err)?;
        let rows = st.query_map([&identity.0[..]], |r| r.get(0)).map_err(sql_err)?;
        rows.collect::<Result<_, _>>().map_err(sql_err)
    }

    /// Identities that have rotated their keys or revoked a device.
    pub fn amended_identities(&self) -> Result<Vec<IdentityId>, Error> {
        let mut st = self
            .db
            .prepare_cached(
                "SELECT identity FROM key_events UNION SELECT identity FROM revocations",
            )
            .map_err(sql_err)?;
        let rows = st.query_map([], |r| r.get::<_, Vec<u8>>(0)).map_err(sql_err)?;
        rows.map(|r| Ok(IdentityId(hash_col(r.map_err(sql_err)?)?))).collect()
    }

    /// The key event log of `identity`, verified from the stored bytes: its
    /// current keys, its key event ids, and whether it is compromised.
    pub fn key_log(&self, identity: &IdentityId) -> Result<Option<KeyLog>, Error> {
        let Some(inception) = self.inception(identity)? else { return Ok(None) };
        let mut log = KeyLog::new(inception);
        for wire in self.rotation_wires(identity)? {
            log.add(Rotation::decode(&wire)?)?;
        }
        Ok(Some(log))
    }

    /// Store a device revocation after verifying it against its identity's key
    /// event log, which must already be stored. It takes effect immediately.
    ///
    /// A revocation signed under a contested key event counts too. Otherwise a
    /// thief could undo one by forking the key event log.
    pub fn insert_revocation(&self, wire: &[u8]) -> Result<Inserted, Error> {
        let rev = Revocation::decode(wire)?;
        let log = self
            .cache()?
            .log(self, &rev.identity)?
            .ok_or(Error::Missing("identity of revocation"))?;
        rev.verify(&log)?;
        let n = self
            .db
            .prepare_cached(
                "INSERT OR IGNORE INTO revocations (id, identity, device, revoked_from, wire)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .map_err(sql_err)?
            .execute(params![
                &rev.id()[..],
                &rev.identity.0[..],
                &rev.device.as_bytes()[..],
                to_i64(rev.revoked_from)?,
                wire
            ])
            .map_err(sql_err)?;
        if n == 0 {
            return Ok(Inserted::Duplicate);
        }
        self.verified.borrow_mut().clear();
        Ok(Inserted::New)
    }

    /// Raw revocation records published by `identity` that count.
    pub fn revocation_wires(&self, identity: &IdentityId) -> Result<Vec<Vec<u8>>, Error> {
        let mut st = self
            .db
            .prepare_cached(
                "SELECT wire FROM revocations WHERE identity = ?1 AND superseded = 0 ORDER BY id",
            )
            .map_err(sql_err)?;
        let rows = st.query_map([&identity.0[..]], |r| r.get(0)).map_err(sql_err)?;
        rows.collect::<Result<_, _>>().map_err(sql_err)
    }

    /// If `identity` has revoked `device`: the time from which its events are
    /// rejected (the earliest, if it was revoked more than once).
    pub fn revoked_from(
        &self,
        identity: &IdentityId,
        device: &[u8; 32],
    ) -> Result<Option<u64>, Error> {
        let t: Option<i64> = self
            .db
            .prepare_cached(
                "SELECT MIN(revoked_from) FROM revocations
                 WHERE identity = ?1 AND device = ?2 AND superseded = 0",
            )
            .map_err(sql_err)?
            .query_row(params![&identity.0[..], &device[..]], |r| r.get(0))
            .map_err(sql_err)?;
        t.map(from_i64).transpose()
    }

    /// Store a device certificate after verifying it against its identity's key
    /// event log, which must already be stored. A certificate that starts at or
    /// after the device's revocation is refused. Older ones are still needed to
    /// check the device's older events.
    pub fn insert_cert(&self, wire: &[u8]) -> Result<Inserted, Error> {
        let cert = DeviceCert::decode(wire)?;
        let log = self
            .cache()?
            .log(self, &cert.identity)?
            .ok_or(Error::Missing("identity of certificate"))?;
        if self
            .revoked_from(&cert.identity, cert.device.as_bytes())?
            .is_some_and(|t| cert.valid_from >= t)
        {
            return Err(Error::Revoked);
        }
        cert.verify(&log)?;
        let n = self
            .db
            .prepare_cached(
                "INSERT OR IGNORE INTO certs (id, identity, device, valid_from, valid_until, wire)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )
            .map_err(sql_err)?
            .execute(params![
                &cert.id()[..],
                &cert.identity.0[..],
                &cert.device.as_bytes()[..],
                to_i64(cert.valid_from)?,
                to_i64(cert.valid_until)?,
                wire
            ])
            .map_err(sql_err)?;
        Ok(if n == 0 { Inserted::Duplicate } else { Inserted::New })
    }

    /// A stored certificate (not re-verified).
    pub fn cert(&self, id: &Hash) -> Result<Option<DeviceCert>, Error> {
        self.cert_wire(id)?.map(|w| DeviceCert::decode(&w)).transpose()
    }

    /// Raw stored certificate.
    pub fn cert_wire(&self, id: &Hash) -> Result<Option<Vec<u8>>, Error> {
        self.db
            .prepare_cached("SELECT wire FROM certs WHERE id = ?1")
            .map_err(sql_err)?
            .query_row([&id[..]], |r| r.get(0))
            .optional()
            .map_err(sql_err)
    }

    /// Raw certificates from `author` for `device`, oldest first. Certificates that
    /// start after the device was revoked, or that were signed with replaced keys,
    /// are left out: nobody accepts them.
    pub fn cert_wires_for(
        &self,
        author: &IdentityId,
        device: &[u8; 32],
    ) -> Result<Vec<Vec<u8>>, Error> {
        let mut st = self
            .db
            .prepare_cached(
                "SELECT wire FROM certs c WHERE identity = ?1 AND device = ?2 AND superseded = 0
                   AND NOT EXISTS (SELECT 1 FROM revocations r WHERE r.identity = c.identity
                                   AND r.device = c.device AND r.revoked_from <= c.valid_from
                                   AND r.superseded = 0)
                 ORDER BY valid_from, id",
            )
            .map_err(sql_err)?;
        let rows =
            st.query_map(params![&author.0[..], &device[..]], |r| r.get(0)).map_err(sql_err)?;
        rows.collect::<Result<_, _>>().map_err(sql_err)
    }

    /// The newest certificate (wire form) of each of `identity`'s devices: the one
    /// that lasts longest. Several, if they end at the same second.
    pub fn newest_cert_wires(&self, identity: &IdentityId) -> Result<Vec<Vec<u8>>, Error> {
        let mut st = self
            .db
            .prepare_cached(
                "SELECT wire FROM certs c WHERE identity = ?1 AND superseded = 0 AND valid_until =
                   (SELECT MAX(valid_until) FROM certs n
                    WHERE n.identity = c.identity AND n.device = c.device AND n.superseded = 0)
                 ORDER BY device, id",
            )
            .map_err(sql_err)?;
        let rows = st.query_map([&identity.0[..]], |r| r.get(0)).map_err(sql_err)?;
        rows.collect::<Result<_, _>>().map_err(sql_err)
    }

    /// Every device `identity` has certified, sorted by name.
    pub fn devices(&self, identity: &IdentityId) -> Result<Vec<DeviceInfo>, Error> {
        let Some(log) = self.key_log(identity)? else { return Ok(Vec::new()) };
        let seq = |key_event: &Hash| log.get(key_event).map(|k| k.seq);
        let mut devices: Vec<DeviceInfo> = Vec::new();
        for wire in self.newest_cert_wires(identity)? {
            let cert = DeviceCert::decode(&wire)?;
            let device = *cert.device.as_bytes();
            if let Some(last) = devices.last()
                && last.device == device
            {
                // A tie: the one signed under the later key event is newer.
                if seq(&last.key_event_id) >= seq(&cert.key_event_id) {
                    continue;
                }
                devices.pop();
            }
            let (auto_renew, last_auto_renewal) = self.approval(&device)?.unzip();
            devices.push(DeviceInfo {
                device,
                name: cert.name,
                key_event_id: cert.key_event_id,
                valid_until: cert.valid_until,
                revoked_from: self.revoked_from(identity, &device)?,
                auto_renew,
                last_auto_renewal: last_auto_renewal.flatten(),
            });
        }
        devices.sort_by(|a, b| (&a.name, a.device).cmp(&(&b.name, b.device)));
        Ok(devices)
    }

    /// Was `device` approved here? If so: may it renew its certificate during a
    /// sync, and when did it last do that?
    fn approval(&self, device: &[u8; 32]) -> Result<Option<(bool, Option<u64>)>, Error> {
        let row: Option<(bool, Option<i64>)> = self
            .db
            .prepare_cached("SELECT auto_renew, renewed_at FROM approved_devices WHERE device = ?1")
            .map_err(sql_err)?
            .query_row([&device[..]], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(sql_err)?;
        row.map(|(on, at)| Ok((on, at.map(from_i64).transpose()?))).transpose()
    }

    /// The owner approved `device` on this (primary) device. From now on it may
    /// renew its certificate by itself, unless that was switched off before.
    pub fn approve_device(&self, device: &[u8; 32]) -> Result<(), Error> {
        self.db
            .prepare_cached("INSERT OR IGNORE INTO approved_devices (device) VALUES (?1)")
            .map_err(sql_err)?
            .execute([&device[..]])
            .map_err(sql_err)?;
        Ok(())
    }

    /// The owner switches automatic renewal of `device` on or off.
    pub fn set_auto_renew(&self, device: &[u8; 32], on: bool) -> Result<(), Error> {
        self.db
            .prepare_cached(
                "INSERT INTO approved_devices (device, auto_renew) VALUES (?1, ?2)
                 ON CONFLICT (device) DO UPDATE SET auto_renew = ?2",
            )
            .map_err(sql_err)?
            .execute(params![&device[..], on])
            .map_err(sql_err)?;
        Ok(())
    }

    /// Remember that `device` renewed its certificate by itself.
    pub(crate) fn note_auto_renewal(&self, device: &[u8; 32], at: u64) -> Result<(), Error> {
        self.db
            .prepare_cached("UPDATE approved_devices SET renewed_at = ?2 WHERE device = ?1")
            .map_err(sql_err)?
            .execute(params![&device[..], to_i64(at)?])
            .map_err(sql_err)?;
        Ok(())
    }

    /// A certificate for `device` that does not need renewing at time `now`: signed
    /// with the identity's current keys and good for at least another
    /// [`RENEW_BEFORE`] seconds.
    pub fn fresh_cert(
        &self,
        identity: &IdentityId,
        device: &[u8; 32],
        now: u64,
    ) -> Result<Option<DeviceCert>, Error> {
        let Some(log) = self.key_log(identity)? else { return Ok(None) };
        let current = *log.current()?.id;
        let certs = self.certs_covering(identity, device, now)?;
        Ok(certs
            .into_iter()
            .filter(|c| c.key_event_id == current && c.valid_until - now >= RENEW_BEFORE)
            .max_by_key(|c| c.valid_until))
    }

    /// Should `device` ask for a new certificate at time `now`? Not if its
    /// certificate is fresh, and not if asking is pointless: it has expired, the
    /// device was revoked, or the identity is compromised.
    pub fn needs_renewal(
        &self,
        identity: &IdentityId,
        device: &[u8; 32],
        now: u64,
    ) -> Result<bool, Error> {
        if self.certs_covering(identity, device, now)?.is_empty()
            || self.revoked_from(identity, device)?.is_some()
        {
            return Ok(false);
        }
        match self.fresh_cert(identity, device, now) {
            Ok(fresh) => Ok(fresh.is_none()),
            Err(Error::Compromised) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Certificates from `author` for `device` whose window contains `t`, without
    /// those signed with replaced keys.
    pub fn certs_covering(
        &self,
        author: &IdentityId,
        device: &[u8; 32],
        t: u64,
    ) -> Result<Vec<DeviceCert>, Error> {
        self.all_certs_covering(author, device, t, false)
    }

    fn all_certs_covering(
        &self,
        author: &IdentityId,
        device: &[u8; 32],
        t: u64,
        superseded: bool,
    ) -> Result<Vec<DeviceCert>, Error> {
        let t = to_i64(t)?;
        let mut st = self
            .db
            .prepare_cached(
                "SELECT wire FROM certs WHERE identity = ?1 AND device = ?2
                   AND valid_from <= ?3 AND valid_until > ?3 AND superseded <= ?4
                 ORDER BY valid_from DESC, id",
            )
            .map_err(sql_err)?;
        let rows = st
            .query_map(params![&author.0[..], &device[..], t, superseded], |r| {
                r.get::<_, Vec<u8>>(0)
            })
            .map_err(sql_err)?;
        rows.map(|w| DeviceCert::decode(&w.map_err(sql_err)?)).collect()
    }

    /// Spec 4.2 rules 2–3: signature, plus a certificate from the author for the
    /// device key covering `created_at`. Certificate signatures are checked once
    /// per certificate id and remembered in `cache`.
    ///
    /// `Ok(true)` means the event is valid but every certificate for it was
    /// signed under a contested key event. Such events are still stored, so that
    /// nodes end up with the same data whichever branch they heard of first.
    fn check_event(&self, ev: &SignedEvent, cache: &mut Verified) -> Result<bool, Error> {
        let e = ev.event();
        ev.verify_signature()?;
        // Not cached, so a new revocation applies at once. It is one index lookup.
        if self.revoked_from(&e.author, &e.device)?.is_some_and(|t| e.created_at >= t) {
            return Err(Error::Revoked);
        }
        let log = cache.log(self, &e.author)?.ok_or(Error::Missing("author identity"))?;
        if cache.certs.len() >= Verified::MAX {
            cache.certs.clear();
        }
        let cache = &mut cache.certs;
        // Superseded ones too: `verify` refuses them and says why.
        let certs = self.all_certs_covering(&e.author, &e.device, e.created_at, true)?;
        let verify = |cert: &DeviceCert| {
            cert.verify(&log)?;
            Ok(log.get(&cert.key_event_id).is_none_or(|k| log.contested(&k)))
        };
        let mut result = Err(Error::Missing("certificate covering this event"));
        for cert in &certs {
            let checked = ev
                .check_cert(cert)
                .and_then(|()| cache.entry(cert.id()).or_insert_with(|| verify(cert)).clone());
            match checked {
                Ok(false) => return Ok(false),
                Ok(true) => result = Ok(true),
                Err(e) if result.is_err() => result = Err(e),
                Err(_) => {}
            }
        }
        result
    }

    // -- events --------------------------------------------------------------

    /// Validate and store an event. A certificate covering it, its author's
    /// identity and (for `seq` > 0) its previous event must already be stored.
    pub fn insert_event(&self, wire: &[u8]) -> Result<Inserted, Error> {
        let ev = SignedEvent::decode(wire)?;
        let e = ev.event();
        if self.has_event(ev.id())? {
            return Ok(Inserted::Duplicate);
        }
        self.check_event(&ev, &mut *self.cache()?)?;

        if let Some(prev) = e.prev {
            let prev_wire = self.event_wire(&prev)?.ok_or(Error::Missing("previous event"))?;
            event::check_link(Some(&SignedEvent::decode(&prev_wire)?), &ev)?;
        } else {
            event::check_link(None, &ev)?;
        }

        let fork: bool = self
            .db
            .prepare_cached("SELECT EXISTS (SELECT 1 FROM events WHERE device = ?1 AND seq = ?2)")
            .map_err(sql_err)?
            .query_row(params![&e.device[..], to_i64(e.seq)?], |r| r.get(0))
            .map_err(sql_err)?;

        // Nests inside the batch transaction of `insert_events`.
        self.savepoint(|| {
            self.db
                .prepare_cached(
                    "INSERT INTO events (id, author, device, seq, kind, created_at, wire)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )
                .map_err(sql_err)?
                .execute(params![
                    &ev.id()[..],
                    &e.author.0[..],
                    &e.device[..],
                    to_i64(e.seq)?,
                    to_i64(e.kind)?,
                    to_i64(e.created_at)?,
                    wire
                ])
                .map_err(sql_err)?;
            if fork {
                self.db
                    .prepare_cached("INSERT OR IGNORE INTO forked_devices (device) VALUES (?1)")
                    .map_err(sql_err)?
                    .execute([&e.device[..]])
                    .map_err(sql_err)?;
            }
            Ok(())
        })?;
        Ok(if fork { Inserted::Fork } else { Inserted::New })
    }

    /// Validate and store many events in one database transaction (much faster
    /// than one commit each). Events are applied in order, so later ones may
    /// depend on earlier ones. Each gets its own result; an invalid event is
    /// skipped and the rest are still stored. A database failure aborts the
    /// whole batch.
    pub fn insert_events(&self, wires: &[Vec<u8>]) -> Result<Vec<Result<Inserted, Error>>, Error> {
        self.db.execute_batch("BEGIN IMMEDIATE").map_err(sql_err)?;
        let mut results = Vec::with_capacity(wires.len());
        for w in wires {
            match self.insert_event(w) {
                Err(Error::Storage(e)) => {
                    let _ = self.db.execute_batch("ROLLBACK");
                    return Err(Error::Storage(e));
                }
                r => results.push(r),
            }
        }
        self.db.execute_batch("COMMIT").map_err(sql_err)?;
        Ok(results)
    }

    /// Is an event with this id stored?
    pub fn has_event(&self, id: &Hash) -> Result<bool, Error> {
        self.db
            .prepare_cached("SELECT EXISTS (SELECT 1 FROM events WHERE id = ?1)")
            .map_err(sql_err)?
            .query_row([&id[..]], |r| r.get(0))
            .map_err(sql_err)
    }

    /// Raw stored event.
    pub fn event_wire(&self, id: &Hash) -> Result<Option<Vec<u8>>, Error> {
        self.db
            .prepare_cached("SELECT wire FROM events WHERE id = ?1")
            .map_err(sql_err)?
            .query_row([&id[..]], |r| r.get(0))
            .optional()
            .map_err(sql_err)
    }

    /// Chain heads: for every device chain held, `(device, seq, id)` of its
    /// highest event. A fork at the head gives several entries for one device.
    pub fn heads(&self) -> Result<Vec<(Hash, u64, Hash)>, Error> {
        let mut st = self
            .db
            .prepare_cached(
                "SELECT e.device, e.seq, e.id FROM events e
                 JOIN (SELECT device, MAX(seq) AS top FROM events GROUP BY device) h
                   ON e.device = h.device AND e.seq = h.top
                 ORDER BY e.device, e.id",
            )
            .map_err(sql_err)?;
        let rows = st
            .query_map([], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?, r.get::<_, Vec<u8>>(2)?))
            })
            .map_err(sql_err)?;
        rows.map(|r| {
            let (d, s, id) = r.map_err(sql_err)?;
            Ok((hash_col(d)?, from_i64(s)?, hash_col(id)?))
        })
        .collect()
    }

    /// `device`'s events with `seq` ≥ `from`, as `(seq, id, wire)` in `seq` order.
    /// Fork evidence is included.
    pub fn events_from(
        &self,
        device: &Hash,
        from: u64,
    ) -> Result<Vec<(u64, Hash, Vec<u8>)>, Error> {
        let mut st = self
            .db
            .prepare_cached(
                "SELECT seq, id, wire FROM events WHERE device = ?1 AND seq >= ?2 ORDER BY seq, id",
            )
            .map_err(sql_err)?;
        let rows = st
            .query_map(params![&device[..], to_i64(from)?], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?))
            })
            .map_err(sql_err)?;
        rows.map(|r| {
            let (s, id, w) = r.map_err(sql_err)?;
            Ok((from_i64(s)?, hash_col(id)?, w))
        })
        .collect()
    }

    /// Like [`Self::events_from`], without events from after the device was
    /// revoked, or whose only certificates were signed with replaced keys. Those
    /// are only kept here as evidence; peers would refuse them.
    pub fn relayable_events_from(
        &self,
        device: &Hash,
        from: u64,
    ) -> Result<Vec<(u64, Hash, Vec<u8>)>, Error> {
        let mut events = self.events_from(device, from)?;
        let Some(author) = self.chain_author(device)? else { return Ok(events) };
        let revoked = self.revoked_from(&author, device)?;
        let windows = self.windows_if_superseded(&author, device)?;
        if revoked.is_some() || windows.is_some() {
            events.retain(|(_, _, w)| {
                let Ok(ev) = SignedEvent::decode(w) else { return false };
                let t = ev.event().created_at;
                revoked.is_none_or(|r| t < r)
                    && windows.as_ref().is_none_or(|w| w.iter().any(|w| w.contains(&t)))
            });
        }
        Ok(events)
    }

    /// If any certificate of `device` was signed with replaced keys: the validity
    /// windows of those that count. `None` in the normal case.
    fn windows_if_superseded(
        &self,
        identity: &IdentityId,
        device: &[u8; 32],
    ) -> Result<Option<Vec<std::ops::Range<u64>>>, Error> {
        let mut st = self
            .db
            .prepare_cached(
                "SELECT valid_from, valid_until, superseded FROM certs
                 WHERE identity = ?1 AND device = ?2",
            )
            .map_err(sql_err)?;
        let rows = st
            .query_map(params![&identity.0[..], &device[..]], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, bool>(2)?))
            })
            .map_err(sql_err)?;
        let (mut windows, mut any) = (Vec::new(), false);
        for row in rows {
            let (from, until, superseded) = row.map_err(sql_err)?;
            if superseded {
                any = true;
            } else {
                windows.push(from_i64(from)?..from_i64(until)?);
            }
        }
        Ok(any.then_some(windows))
    }

    /// Wire bytes of `device`'s events with `seq` > `after` (all of them for
    /// `None`), in `seq` order. Fork evidence is included.
    pub fn events_after(&self, device: &Hash, after: Option<u64>) -> Result<Vec<Vec<u8>>, Error> {
        let from = match after {
            Some(s) => s.checked_add(1).ok_or(Error::Invalid("seq overflow"))?,
            None => 0,
        };
        Ok(self.events_from(device, from)?.into_iter().map(|(_, _, w)| w).collect())
    }

    /// The author of a device chain, if any of its events are stored.
    pub fn chain_author(&self, device: &Hash) -> Result<Option<IdentityId>, Error> {
        let a: Option<Vec<u8>> = self
            .db
            .prepare_cached("SELECT author FROM events WHERE device = ?1 LIMIT 1")
            .map_err(sql_err)?
            .query_row([&device[..]], |r| r.get(0))
            .optional()
            .map_err(sql_err)?;
        a.map(|a| hash_col(a).map(IdentityId)).transpose()
    }

    /// Devices flagged for forking their chain.
    pub fn forked_devices(&self) -> Result<Vec<Hash>, Error> {
        let mut st =
            self.db.prepare_cached("SELECT device FROM forked_devices").map_err(sql_err)?;
        let rows = st.query_map([], |r| r.get::<_, Vec<u8>>(0)).map_err(sql_err)?;
        rows.map(|r| hash_col(r.map_err(sql_err)?)).collect()
    }

    /// Text posts, newest first. Every item's stored bytes are verified again;
    /// events at a forked position are left out (neither is authoritative), and so
    /// are events from after their device was revoked.
    pub fn feed(&self, limit: usize) -> Result<Vec<FeedItem>, Error> {
        let mut st = self
            .db
            .prepare_cached(
                "SELECT e.id, e.author, e.device, e.seq, e.created_at, e.wire FROM events e
                 WHERE e.kind = ?1
                   AND (SELECT COUNT(*) FROM events f WHERE f.device = e.device AND f.seq = e.seq) = 1
                   AND NOT EXISTS (SELECT 1 FROM revocations r WHERE r.identity = e.author
                                   AND r.device = e.device AND r.revoked_from <= e.created_at
                                   AND r.superseded = 0)
                 ORDER BY e.created_at DESC, e.id LIMIT ?2",
            )
            .map_err(sql_err)?;
        let rows = st
            .query_map(params![to_i64(kind::TEXT_NOTE)?, limit as i64], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, Vec<u8>>(5)?,
                ))
            })
            .map_err(sql_err)?;

        // A fresh cache: the feed re-verifies identities and certificates from
        // the stored bytes (once each per call), so database edits are caught.
        let mut cache = Verified::default();
        let mut out = Vec::new();
        for row in rows {
            let (id, author, device, seq, created_at, wire) = row.map_err(sql_err)?;
            let (id, author, device) =
                (hash_col(id)?, IdentityId(hash_col(author)?), hash_col(device)?);
            let decoded = SignedEvent::decode(&wire);
            let text = match &decoded {
                Ok(ev) => String::from_utf8_lossy(&ev.event().content).into_owned(),
                Err(_) => String::new(),
            };
            let verified = decoded.and_then(|ev| {
                // First the signatures, using only what the signed bytes say...
                let contested = self.check_event(&ev, &mut cache)?;
                // ...then the indexed columns must agree with the signed bytes.
                let e = ev.event();
                if *ev.id() != id
                    || e.author != author
                    || e.device != device
                    || to_i64(e.seq)? != seq
                    || to_i64(e.created_at)? != created_at
                {
                    return Err(Error::Invalid("stored columns do not match the event"));
                }
                if contested { Err(Error::Compromised) } else { Ok(()) }
            });
            out.push(FeedItem { id, author, created_at: from_i64(created_at)?, text, verified });
        }
        Ok(out)
    }

    /// The highest `seq` in `device`'s chain and that event's id.
    pub fn chain_head(&self, device: &Hash) -> Result<Option<(u64, Hash)>, Error> {
        let r: Option<(i64, Vec<u8>)> = self
            .db
            .prepare_cached(
                "SELECT seq, id FROM events WHERE device = ?1 ORDER BY seq DESC, id LIMIT 1",
            )
            .map_err(sql_err)?
            .query_row([&device[..]], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(sql_err)?;
        r.map(|(s, id)| Ok((from_i64(s)?, hash_col(id)?))).transpose()
    }

    // -- local settings and secrets -----------------------------------------

    /// Store a local value (e.g. this node's keys).
    pub fn set_local(&self, key: &str, value: &[u8]) -> Result<(), Error> {
        self.db
            .prepare_cached("INSERT OR REPLACE INTO local (key, value) VALUES (?1, ?2)")
            .map_err(sql_err)?
            .execute(params![key, value])
            .map_err(sql_err)?;
        Ok(())
    }

    /// Read a local value.
    pub fn local(&self, key: &str) -> Result<Option<Vec<u8>>, Error> {
        self.db
            .prepare_cached("SELECT value FROM local WHERE key = ?1")
            .map_err(sql_err)?
            .query_row([key], |r| r.get(0))
            .optional()
            .map_err(sql_err)
    }

    /// Run raw SQL. For tests and tooling only (e.g. the tampering demo).
    #[doc(hidden)]
    pub fn raw_execute(&self, sql: &str, args: impl rusqlite::Params) -> Result<usize, Error> {
        self.db.execute(sql, args).map_err(sql_err)
    }
}

fn to_i64(n: u64) -> Result<i64, Error> {
    i64::try_from(n).map_err(|_| Error::Invalid("number too large to store"))
}

fn from_i64(n: i64) -> Result<u64, Error> {
    u64::try_from(n).map_err(|_| Error::Storage("negative number in database".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Event;
    use crate::identity::DEFAULT_CERT_VALIDITY;
    use web4_crypto::{DeviceKeypair, HybridKeypair};

    const T0: u64 = 1_800_000_000;

    struct Node {
        keys: HybridKeypair,
        next: HybridKeypair,
        inc: Inception,
        log: KeyLog,
        cert: DeviceCert,
        dev: DeviceKeypair,
    }

    impl Node {
        fn key(&self) -> [u8; 32] {
            *self.dev.public().as_bytes()
        }
    }

    fn node() -> Node {
        let keys = HybridKeypair::generate().unwrap();
        let next = HybridKeypair::generate().unwrap();
        let inc = Inception::create(&keys, next.public()).unwrap();
        let log = KeyLog::new(inc.clone());
        let dev = DeviceKeypair::generate().unwrap();
        let cert =
            DeviceCert::issue(&keys, &log, dev.public(), "d", T0, DEFAULT_CERT_VALIDITY).unwrap();
        Node { keys, next, inc, log, cert, dev }
    }

    fn post_at(n: &Node, seq: u64, prev: Option<Hash>, text: &str, at: u64) -> SignedEvent {
        Event {
            author: n.inc.id(),
            device: n.key(),
            seq,
            prev,
            created_at: at,
            kind: kind::TEXT_NOTE,
            tags: vec![],
            content: text.as_bytes().to_vec(),
        }
        .sign(&n.dev)
        .unwrap()
    }

    fn post(n: &Node, seq: u64, prev: Option<Hash>, text: &str) -> SignedEvent {
        post_at(n, seq, prev, text, T0 + 10 * (seq + 1))
    }

    fn store_with(n: &Node) -> Store {
        let s = Store::open_in_memory().unwrap();
        s.insert_inception(&n.inc.encode()).unwrap();
        s.insert_cert(&n.cert.encode()).unwrap();
        s
    }

    #[test]
    fn insert_query_round_trip() {
        let n = node();
        let s = store_with(&n);
        let e0 = post(&n, 0, None, "first");
        let e1 = post(&n, 1, Some(*e0.id()), "second");
        assert_eq!(s.insert_event(e0.wire()).unwrap(), Inserted::New);
        assert_eq!(s.insert_event(e1.wire()).unwrap(), Inserted::New);
        assert_eq!(s.insert_event(e1.wire()).unwrap(), Inserted::Duplicate);
        assert_eq!(s.insert_inception(&n.inc.encode()).unwrap(), Inserted::Duplicate);
        assert_eq!(s.insert_cert(&n.cert.encode()).unwrap(), Inserted::Duplicate);

        assert_eq!(s.events_after(&n.key(), None).unwrap(), vec![e0.wire(), e1.wire()]);
        assert_eq!(s.events_after(&n.key(), Some(0)).unwrap(), vec![e1.wire()]);
        assert!(s.events_after(&n.key(), Some(1)).unwrap().is_empty());
        assert_eq!(s.chain_head(&n.key()).unwrap(), Some((1, *e1.id())));
        assert_eq!(s.chain_author(&n.key()).unwrap(), Some(n.inc.id()));
        assert_eq!(s.cert_wires_for(&n.inc.id(), &n.key()).unwrap(), vec![n.cert.encode()]);

        let feed = s.feed(10).unwrap();
        assert_eq!(feed.iter().map(|f| f.text.as_str()).collect::<Vec<_>>(), ["second", "first"]);
        assert!(feed.iter().all(|f| f.verified.is_ok()));
        assert_eq!(s.feed(1).unwrap().len(), 1);
    }

    #[test]
    fn heads_update_and_carry_ids() {
        let a = node();
        let b = node();
        let s = store_with(&a);
        s.insert_inception(&b.inc.encode()).unwrap();
        s.insert_cert(&b.cert.encode()).unwrap();
        assert!(s.heads().unwrap().is_empty());
        let a0 = post(&a, 0, None, "a0");
        s.insert_event(a0.wire()).unwrap();
        assert_eq!(s.heads().unwrap(), vec![(a.key(), 0, *a0.id())]);
        let a1 = post(&a, 1, Some(*a0.id()), "a1");
        let b0 = post(&b, 0, None, "b0");
        s.insert_event(a1.wire()).unwrap();
        s.insert_event(b0.wire()).unwrap();
        let mut want = vec![(a.key(), 1, *a1.id()), (b.key(), 0, *b0.id())];
        want.sort();
        assert_eq!(s.heads().unwrap(), want);
    }

    #[test]
    fn renewal_keeps_one_chain() {
        // Certificate 1 covers [T0, T0+100); certificate 2 (same device key) covers
        // [T0+90, T0+1000). Posts under each continue the same chain.
        let mut n = node();
        n.cert = DeviceCert::issue(&n.keys, &n.log, n.dev.public(), "d", T0, 100).unwrap();
        let s = store_with(&n);
        let renewed =
            DeviceCert::issue(&n.keys, &n.log, n.dev.public(), "d", T0 + 90, 910).unwrap();
        s.insert_cert(&renewed.encode()).unwrap();

        let e0 = post_at(&n, 0, None, "under cert 1", T0 + 10);
        let e1 = post_at(&n, 1, Some(*e0.id()), "under cert 2", T0 + 500);
        assert_eq!(s.insert_event(e0.wire()).unwrap(), Inserted::New);
        assert_eq!(s.insert_event(e1.wire()).unwrap(), Inserted::New);
        assert_eq!(s.heads().unwrap(), vec![(n.key(), 1, *e1.id())]);
        assert_eq!(s.cert_wires_for(&n.inc.id(), &n.key()).unwrap().len(), 2);
        assert!(s.feed(10).unwrap().iter().all(|f| f.verified.is_ok()));
    }

    #[test]
    fn rejects_event_outside_every_certificate_window() {
        let mut n = node();
        n.cert = DeviceCert::issue(&n.keys, &n.log, n.dev.public(), "d", T0, 100).unwrap();
        let s = store_with(&n);
        for t in [T0 - 1, T0 + 100, T0 + 5000] {
            let e = post_at(&n, 0, None, "x", t);
            assert!(s.insert_event(e.wire()).is_err(), "t = {t}");
        }
        // A certificate for another identity's device key does not help either.
        let other = node();
        s.insert_inception(&other.inc.encode()).unwrap();
        s.insert_cert(&other.cert.encode()).unwrap();
        let mut stolen = post(&n, 0, None, "x").event().clone();
        stolen.device = other.key(); // claims the other device, signed by ours
        assert!(s.insert_event(stolen.sign(&n.dev).unwrap().wire()).is_err());
        assert!(s.heads().unwrap().is_empty());
    }

    #[test]
    fn invalid_events_refused() {
        let n = node();
        let s = store_with(&n);
        let e0 = post(&n, 0, None, "ok");
        // Bad signature.
        let mut bad = e0.wire().to_vec();
        *bad.last_mut().unwrap() ^= 1;
        assert!(s.insert_event(&bad).is_err());
        // Gap: seq 1 whose prev is not stored.
        let e1 = post(&n, 1, Some(*e0.id()), "next");
        assert_eq!(s.insert_event(e1.wire()), Err(Error::Missing("previous event")));
        // Unknown identity / certificate.
        let stranger = node();
        assert_eq!(
            s.insert_event(post(&stranger, 0, None, "x").wire()),
            Err(Error::Missing("author identity"))
        );
        s.insert_inception(&stranger.inc.encode()).unwrap();
        assert_eq!(
            s.insert_event(post(&stranger, 0, None, "x").wire()),
            Err(Error::Missing("certificate covering this event"))
        );
        assert_eq!(
            Store::open_in_memory().unwrap().insert_cert(&n.cert.encode()),
            Err(Error::Missing("identity of certificate"))
        );
        // Garbage.
        assert!(s.insert_event(&[0x80]).is_err());
        assert!(s.insert_inception(&[0x00]).is_err());
        assert!(s.heads().unwrap().is_empty());
        // Wrong prev hash.
        s.insert_event(e0.wire()).unwrap();
        let wrong = post(&n, 1, Some([9; 32]), "x");
        assert!(s.insert_event(wrong.wire()).is_err());
    }

    #[test]
    fn batch_insert_applies_in_order_and_skips_bad_ones() {
        let n = node();
        let s = store_with(&n);
        let e0 = post(&n, 0, None, "a");
        let e1 = post(&n, 1, Some(*e0.id()), "b");
        let mut bad = e1.wire().to_vec();
        *bad.last_mut().unwrap() ^= 1;
        let e2 = post(&n, 2, Some(*e1.id()), "c");
        let wires = vec![
            e0.wire().to_vec(),
            bad,
            e1.wire().to_vec(),
            e2.wire().to_vec(),
            e0.wire().to_vec(),
        ];
        let r = s.insert_events(&wires).unwrap();
        assert_eq!(r[0], Ok(Inserted::New));
        assert!(r[1].is_err());
        assert_eq!(
            (r[2].clone(), r[3].clone(), r[4].clone()),
            (Ok(Inserted::New), Ok(Inserted::New), Ok(Inserted::Duplicate))
        );
        assert_eq!(s.heads().unwrap(), vec![(n.key(), 2, *e2.id())]);
        // Still usable for single inserts afterwards (no transaction left open).
        let e3 = post(&n, 3, Some(*e2.id()), "d");
        assert_eq!(s.insert_event(e3.wire()).unwrap(), Inserted::New);
    }

    /// Rotate `n` to its committed next keys; returns the record.
    fn rotate(n: &mut Node) -> Rotation {
        rotate_at(n, T0 + 1)
    }

    fn rotate_at(n: &mut Node, at: u64) -> Rotation {
        let next = HybridKeypair::generate().unwrap();
        let r = Rotation::create(&n.log, &n.next, next.public(), at).unwrap();
        n.log.add(r.clone()).unwrap();
        n.keys = std::mem::replace(&mut n.next, next);
        r
    }

    #[test]
    fn rotation_updates_the_stored_key_log() {
        let mut n = node();
        let s = store_with(&n);
        let id = n.inc.id();
        let e0 = post(&n, 0, None, "old keys");
        s.insert_event(e0.wire()).unwrap(); // fills the cache with the old log
        let wires: Vec<_> = (0..3).map(|_| rotate(&mut n).encode()).collect();
        assert_eq!(s.insert_rotation(&wires[1]), Err(Error::Missing("previous key event")));
        for w in &wires {
            assert_eq!(s.insert_rotation(w).unwrap(), Inserted::New);
            assert_eq!(s.insert_rotation(w).unwrap(), Inserted::Duplicate);
        }
        assert_eq!(s.rotation_wires(&id).unwrap(), wires);
        assert_eq!(s.amended_identities().unwrap(), vec![id]);
        let log = s.key_log(&id).unwrap().unwrap();
        assert_eq!(log.current().unwrap().keys, n.keys.public());
        assert_eq!(log.events().count(), 4);

        // The old certificate still covers events; a new one, under the rotated
        // keys, is accepted although the old log had been cached.
        let e1 = post(&n, 1, Some(*e0.id()), "old certificate");
        s.insert_event(e1.wire()).unwrap();
        let late = T0 + DEFAULT_CERT_VALIDITY;
        let cert = DeviceCert::issue(&n.keys, &n.log, n.dev.public(), "d", late, 100).unwrap();
        s.insert_cert(&cert.encode()).unwrap();
        let e2 = post_at(&n, 2, Some(*e1.id()), "new certificate", late);
        s.insert_event(e2.wire()).unwrap();
        assert!(s.feed(10).unwrap().iter().all(|f| f.verified.is_ok()));
    }

    #[test]
    fn transaction_is_all_or_nothing() {
        let mut n = node();
        let s = store_with(&n);
        let r = rotate(&mut n).encode();
        let failed: Result<(), Error> = s.transaction(|| {
            s.insert_rotation(&r)?;
            s.set_local("k", b"v")?;
            Err(Error::Invalid("stop"))
        });
        assert_eq!(failed, Err(Error::Invalid("stop")));
        assert_eq!(s.local("k").unwrap(), None);
        assert_eq!(s.key_log(&n.inc.id()).unwrap().unwrap().events().count(), 1);
        s.transaction(|| s.insert_rotation(&r)).unwrap();
        assert_eq!(s.key_log(&n.inc.id()).unwrap().unwrap().events().count(), 2);
    }

    #[test]
    fn rotation_needs_its_identity() {
        let mut n = node();
        let r = rotate(&mut n);
        let s = Store::open_in_memory().unwrap();
        assert_eq!(s.insert_rotation(&r.encode()), Err(Error::Missing("identity of key event")));
        assert!(s.insert_rotation(&n.inc.encode()).is_err());
        assert!(s.key_log(&n.inc.id()).unwrap().is_none());
    }

    #[test]
    fn key_log_fork_flags_identity_and_contested_posts() {
        let mut n = node();
        let before = n.log.clone();
        let mine = rotate(&mut n).encode();
        // A thief who holds the same next keys rotates to keys of their own.
        let thief_next = HybridKeypair::generate().unwrap();
        let theirs = Rotation::create(&before, &n.keys, thief_next.public(), 0).unwrap().encode();

        let late = T0 + DEFAULT_CERT_VALIDITY;
        let cert = DeviceCert::issue(&n.keys, &n.log, n.dev.public(), "d", late, 100).unwrap();
        let e0 = post(&n, 0, None, "before");
        let e1 = post_at(&n, 1, Some(*e0.id()), "after", late);
        // The same data in either order ends in the same state.
        for (first, second) in [(&mine, &theirs), (&theirs, &mine)] {
            let s = store_with(&n);
            assert_eq!(s.insert_rotation(first).unwrap(), Inserted::New);
            if first == &mine {
                s.insert_cert(&cert.encode()).unwrap();
                s.insert_event(e0.wire()).unwrap();
                s.insert_event(e1.wire()).unwrap();
                assert!(s.feed(10).unwrap().iter().all(|f| f.verified.is_ok()));
            }
            assert_eq!(s.insert_rotation(second).unwrap(), Inserted::Fork);
            if first != &mine {
                s.insert_cert(&cert.encode()).unwrap();
                s.insert_event(e0.wire()).unwrap();
                s.insert_event(e1.wire()).unwrap();
            }
            assert_eq!(s.rotation_wires(&n.inc.id()).unwrap().len(), 2, "both kept");
            assert!(s.key_log(&n.inc.id()).unwrap().unwrap().compromised());
            let feed = s.feed(10).unwrap();
            assert_eq!(feed[0].verified, Err(Error::Compromised));
            assert_eq!(feed[1].verified, Ok(()), "posts from before the fork stay good");
        }
    }

    fn revoke(n: &Node, from: u64) -> Vec<u8> {
        Revocation::create(&n.keys, &n.log, T0, n.dev.public(), from, "lost").unwrap().encode()
    }

    #[test]
    fn revocation_cuts_the_device_off() {
        let n = node();
        let s = store_with(&n);
        let e0 = post_at(&n, 0, None, "before", T0 + 10);
        let e1 = post_at(&n, 1, Some(*e0.id()), "stored before we knew", T0 + 50);
        let e2 = post_at(&n, 2, Some(*e1.id()), "arrives later", T0 + 60);
        s.insert_event(e0.wire()).unwrap();
        s.insert_event(e1.wire()).unwrap();
        assert_eq!(s.revoked_from(&n.inc.id(), &n.key()).unwrap(), None);

        let rev = revoke(&n, T0 + 50);
        assert_eq!(s.insert_revocation(&rev).unwrap(), Inserted::New);
        assert_eq!(s.insert_revocation(&rev).unwrap(), Inserted::Duplicate);
        assert_eq!(s.revocation_wires(&n.inc.id()).unwrap(), vec![rev]);
        assert_eq!(s.insert_event(e2.wire()), Err(Error::Revoked));
        // Hidden from the feed, but kept, and no longer passed on.
        let texts: Vec<_> = s.feed(10).unwrap().into_iter().map(|f| (f.text, f.verified)).collect();
        assert_eq!(texts, [("before".to_owned(), Ok(()))]);
        assert!(s.has_event(e1.id()).unwrap());
        assert_eq!(s.relayable_events_from(&n.key(), 0).unwrap().len(), 1);

        // No new certificate. One from before is still accepted, on a node that
        // heard of the revocation first, because older posts need it.
        let new = DeviceCert::issue(&n.keys, &n.log, n.dev.public(), "d", T0 + 50, 100).unwrap();
        assert_eq!(s.insert_cert(&new.encode()), Err(Error::Revoked));
        let fresh = Store::open_in_memory().unwrap();
        fresh.insert_inception(&n.inc.encode()).unwrap();
        fresh.insert_revocation(&revoke(&n, T0 + 50)).unwrap();
        fresh.insert_cert(&n.cert.encode()).unwrap();
        assert_eq!(fresh.insert_event(e0.wire()).unwrap(), Inserted::New);
        assert_eq!(fresh.insert_event(e1.wire()), Err(Error::Revoked));

        // Permanent: a later date changes nothing, an earlier one does.
        s.insert_revocation(&revoke(&n, T0 + 1000)).unwrap();
        assert_eq!(s.revoked_from(&n.inc.id(), &n.key()).unwrap(), Some(T0 + 50));
        s.insert_revocation(&revoke(&n, T0 + 5)).unwrap();
        assert!(s.feed(10).unwrap().is_empty());
    }

    #[test]
    fn lists_devices_by_newest_certificate() {
        let n = node();
        let s = store_with(&n);
        let phone = DeviceKeypair::generate().unwrap();
        let cert = |d: &DeviceKeypair, name, from, len| {
            DeviceCert::issue(&n.keys, &n.log, d.public(), name, from, len).unwrap().encode()
        };
        s.insert_cert(&cert(&phone, "new name", T0 + 50, 100)).unwrap();
        s.insert_cert(&cert(&phone, "old name", T0, 100)).unwrap();
        s.insert_revocation(&revoke(&n, T0 + 7)).unwrap();
        let d = s.devices(&n.inc.id()).unwrap();
        assert_eq!(d.len(), 2);
        assert_eq!((d[0].name.as_str(), d[0].device), ("d", n.key()));
        assert_eq!(d[0].revoked_from, Some(T0 + 7));
        assert_eq!((d[1].name.as_str(), d[1].valid_until), ("new name", T0 + 150));
        assert_eq!(d[1].revoked_from, None);
        assert!(s.devices(&IdentityId([0; 32])).unwrap().is_empty());
    }

    #[test]
    fn certificates_ending_together_prefer_the_later_key_event() {
        let mut n = node();
        let s = store_with(&n);
        s.insert_rotation(&rotate(&mut n).encode()).unwrap();
        let renewed =
            DeviceCert::issue(&n.keys, &n.log, n.dev.public(), "d", T0, DEFAULT_CERT_VALIDITY)
                .unwrap();
        s.insert_cert(&renewed.encode()).unwrap();
        assert_eq!(s.newest_cert_wires(&n.inc.id()).unwrap().len(), 2);
        let d = s.devices(&n.inc.id()).unwrap();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].key_event_id, renewed.key_event_id);
    }

    /// The old keys were stolen and used after they had been replaced.
    #[test]
    fn records_signed_with_replaced_keys_stop_counting() {
        let mut n = node();
        let (old_keys, old_log) =
            (HybridKeypair::from_secret_bytes(&n.keys.secret_bytes()), n.log.clone());
        let s = store_with(&n);
        let e0 = post(&n, 0, None, "mine"); // T0 + 10
        s.insert_event(e0.wire()).unwrap();

        // The thief certifies a device of their own and revokes the owner's, both
        // later than a rotation we have not heard of yet.
        let mut thief = node();
        thief.inc = n.inc.clone();
        let forged =
            DeviceCert::issue(&old_keys, &old_log, thief.dev.public(), "t", T0 + 60, 1000).unwrap();
        let theirs = post_at(&thief, 0, None, "not mine", T0 + 70);
        let rev =
            Revocation::create(&old_keys, &old_log, T0 + 60, n.dev.public(), T0, "ha").unwrap();
        s.insert_cert(&forged.encode()).unwrap();
        s.insert_event(theirs.wire()).unwrap();
        s.insert_revocation(&rev.encode()).unwrap();
        assert_eq!(s.devices(&n.inc.id()).unwrap().len(), 2);

        // The rotation arrives: all of that is void, whoever heard of it first.
        let before = n.log.clone();
        let rotation = rotate_at(&mut n, T0 + 50).encode();
        s.insert_rotation(&rotation).unwrap();
        let devices = s.devices(&n.inc.id()).unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!((devices[0].device, devices[0].revoked_from), (n.key(), None));
        assert!(s.revocation_wires(&n.inc.id()).unwrap().is_empty());
        assert!(s.cert_wires_for(&n.inc.id(), &thief.key()).unwrap().is_empty());
        assert!(s.certs_covering(&n.inc.id(), &thief.key(), T0 + 70).unwrap().is_empty());
        assert!(s.relayable_events_from(&thief.key(), 0).unwrap().is_empty());
        assert_eq!(s.relayable_events_from(&n.key(), 0).unwrap().len(), 1);
        let feed: Vec<_> = s.feed(10).unwrap().into_iter().map(|f| f.verified).collect();
        assert_eq!(feed, [Err(Error::Superseded), Ok(())]);

        let late = Store::open_in_memory().unwrap();
        late.insert_inception(&n.inc.encode()).unwrap();
        late.insert_rotation(&rotation).unwrap();
        late.insert_cert(&n.cert.encode()).unwrap();
        assert_eq!(late.insert_cert(&forged.encode()), Err(Error::Superseded));
        assert_eq!(late.insert_revocation(&rev.encode()), Err(Error::Superseded));
        assert_eq!(late.insert_event(e0.wire()).unwrap(), Inserted::New);

        // A revocation from before the rotation stays, even if a fork claims the
        // keys were replaced much earlier.
        let early =
            Revocation::create(&old_keys, &old_log, T0 + 49, n.dev.public(), T0, "").unwrap();
        s.insert_revocation(&early.encode()).unwrap();
        let other = HybridKeypair::generate().unwrap();
        let fork = Rotation::create(&before, &n.keys, other.public(), 0).unwrap();
        assert_eq!(s.insert_rotation(&fork.encode()).unwrap(), Inserted::Fork);
        assert_eq!(s.revoked_from(&n.inc.id(), &n.key()).unwrap(), Some(T0));

        // Even if the thief's fork was heard of first.
        let s = store_with(&n);
        s.insert_revocation(&early.encode()).unwrap();
        s.insert_rotation(&fork.encode()).unwrap();
        s.insert_rotation(&rotation).unwrap();
        assert_eq!(s.revoked_from(&n.inc.id(), &n.key()).unwrap(), Some(T0));
        assert_eq!(s.devices(&n.inc.id()).unwrap().len(), 1);
    }

    #[test]
    fn revocation_by_another_identity_is_refused_or_harmless() {
        let (n, other) = (node(), node());
        let s = store_with(&n);
        let rev = Revocation::create(&other.keys, &other.log, T0, n.dev.public(), T0, "x").unwrap();
        assert_eq!(
            s.insert_revocation(&rev.encode()),
            Err(Error::Missing("identity of revocation"))
        );
        // Relabelled as N's: the signature does not match N's keys.
        let mut forged = rev.clone();
        (forged.identity, forged.key_event_id) = (n.inc.id(), n.inc.id().0);
        assert!(matches!(s.insert_revocation(&forged.encode()), Err(Error::Crypto(_))));
        // Genuine, from an identity that merely names N's device: no effect on N.
        s.insert_inception(&other.inc.encode()).unwrap();
        s.insert_revocation(&rev.encode()).unwrap();
        assert_eq!(s.insert_event(post(&n, 0, None, "x").wire()).unwrap(), Inserted::New);
        assert_eq!(s.feed(10).unwrap().len(), 1);
    }

    #[test]
    fn key_events_and_revocations_clear_the_cache() {
        let mut n = node();
        let s = store_with(&n);
        let cached = |s: &Store| {
            let c = s.verified.borrow();
            (c.logs.len(), c.certs.len())
        };
        let e0 = post(&n, 0, None, "a");
        s.insert_event(e0.wire()).unwrap();
        assert_eq!(cached(&s), (1, 1));
        s.insert_rotation(&rotate(&mut n).encode()).unwrap();
        assert_eq!(cached(&s), (0, 0));
        let e1 = post(&n, 1, Some(*e0.id()), "b");
        s.insert_event(e1.wire()).unwrap();
        assert_eq!(cached(&s), (1, 1));
        s.insert_revocation(&revoke(&n, T0 + 30)).unwrap();
        assert_eq!(cached(&s), (0, 0));
        let e2 = post(&n, 2, Some(*e1.id()), "c");
        assert_eq!(s.insert_event(e2.wire()), Err(Error::Revoked));
    }

    #[test]
    fn cache_notices_another_process() {
        let dir = std::env::temp_dir().join(format!("web4-cache-test-{}", std::process::id()));
        let path = dir.join("web4.sqlite");
        let mut n = node();
        let serve = Store::open(&path).unwrap();
        serve.insert_inception(&n.inc.encode()).unwrap();
        serve.insert_cert(&n.cert.encode()).unwrap();
        let e0 = post(&n, 0, None, "a");
        serve.insert_event(e0.wire()).unwrap();
        // A second connection rotates and renews, as `web4` would next to `serve`.
        let late = T0 + DEFAULT_CERT_VALIDITY;
        let cli = Store::open(&path).unwrap();
        cli.insert_rotation(&rotate(&mut n).encode()).unwrap();
        let cert = DeviceCert::issue(&n.keys, &n.log, n.dev.public(), "d", late, 100).unwrap();
        cli.insert_cert(&cert.encode()).unwrap();
        let e1 = post_at(&n, 1, Some(*e0.id()), "b", late);
        assert_eq!(serve.insert_event(e1.wire()).unwrap(), Inserted::New);
        drop((serve, cli));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn version_1_database_is_upgraded() {
        let dir = std::env::temp_dir().join(format!("web4-v1-test-{}", std::process::id()));
        let path = dir.join("web4.sqlite");
        let mut n = node();
        {
            let s = Store::open(&path).unwrap();
            s.insert_inception(&n.inc.encode()).unwrap();
            s.insert_cert(&n.cert.encode()).unwrap();
            s.db.execute_batch(
                "DROP TABLE key_events; DROP TABLE revocations; DROP TABLE approved_devices;
                 ALTER TABLE certs DROP COLUMN superseded; PRAGMA user_version = 1;",
            )
            .unwrap();
        }
        let s = Store::open(&path).unwrap();
        assert_eq!(s.devices(&n.inc.id()).unwrap().len(), 1);
        let rotation = rotate(&mut n).encode();
        assert_eq!(s.insert_rotation(&rotation).unwrap(), Inserted::New);
        // Version 3 had an older record format: refused once it holds such records.
        let to_v3 = "DROP TABLE approved_devices; ALTER TABLE certs DROP COLUMN superseded;
                     PRAGMA user_version = 3;";
        s.db.execute_batch(to_v3).unwrap();
        drop(s);
        let refused = Store::open(&path);
        assert!(matches!(refused, Err(Error::Storage(e)) if e.contains("pre-release")));
        let c = Connection::open(&path).unwrap();
        c.execute_batch("DELETE FROM key_events").unwrap();
        drop(c);
        let s = Store::open(&path).unwrap();
        assert_eq!(s.insert_rotation(&rotation).unwrap(), Inserted::New);
        drop(s);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn forks_kept_as_evidence() {
        let n = node();
        let s = store_with(&n);
        let a = post(&n, 0, None, "one");
        let b = post(&n, 0, None, "two");
        assert_eq!(s.insert_event(a.wire()).unwrap(), Inserted::New);
        assert_eq!(s.insert_event(b.wire()).unwrap(), Inserted::Fork);
        assert_eq!(s.forked_devices().unwrap(), vec![n.key()]);
        assert_eq!(s.events_after(&n.key(), None).unwrap().len(), 2);
        assert_eq!(s.heads().unwrap().len(), 2, "both fork heads are reported");
        assert!(s.feed(10).unwrap().is_empty(), "forked posts are not shown");
    }

    #[test]
    fn tampering_in_database_is_detected() {
        let n = node();
        let s = store_with(&n);
        let e0 = post(&n, 0, None, "hello");
        s.insert_event(e0.wire()).unwrap();
        // Edit the stored bytes: change "hello" to "jello".
        let mut wire = e0.wire().to_vec();
        let pos = wire.windows(5).position(|w| w == b"hello").unwrap();
        wire[pos] = b'j';
        s.raw_execute("UPDATE events SET wire = ?1", [&wire]).unwrap();
        let feed = s.feed(10).unwrap();
        assert_eq!(feed.len(), 1);
        assert!(matches!(feed[0].verified, Err(Error::Crypto(_))));
        // Edit only an index column.
        s.raw_execute("UPDATE events SET wire = ?1, created_at = 5", [e0.wire()]).unwrap();
        assert!(s.feed(10).unwrap()[0].verified.is_err());
    }

    #[test]
    fn local_values_file_db_and_format_check() {
        let dir = std::env::temp_dir().join(format!("web4-store-test-{}", std::process::id()));
        let path = dir.join("web4.sqlite");
        {
            let s = Store::open(&path).unwrap();
            assert_eq!(s.local("k").unwrap(), None);
            s.set_local("k", b"v").unwrap();
        }
        let s = Store::open(&path).unwrap();
        assert_eq!(s.local("k").unwrap().as_deref(), Some(&b"v"[..]));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        drop(s);

        // A database without a format version (pre-release layout) is refused.
        let old = dir.join("old.sqlite");
        let c = Connection::open(&old).unwrap();
        c.execute_batch("CREATE TABLE certs (id BLOB)").unwrap();
        drop(c);
        assert!(matches!(Store::open(&old), Err(Error::Storage(_))));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
