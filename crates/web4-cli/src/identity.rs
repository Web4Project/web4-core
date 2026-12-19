//! `web4 identity …`: rotate the identity keys and show the identity's state
//! (spec 3.2).

use crate::{K_IDENTITY, Node, Res, device, err, not_primary, now, renew_own, write_secret};
use clap::Subcommand;
use std::path::{Path, PathBuf};
use web4_core::crypto::{Hash, HybridKeypair};
use web4_core::keylog::{KeyLog, Rotation};
use web4_core::link::fingerprint;

#[derive(Subcommand)]
pub enum IdentityCommand {
    /// Replace the identity keys with the prepared next ones (primary device only)
    ///
    /// The identity ID stays the same. The file with the next keys is then
    /// overwritten with a new set for the following rotation.
    Rotate {
        /// File with the next keys [default: next-identity.key in the data directory]
        #[arg(long, value_name = "FILE")]
        next_key: Option<PathBuf>,
    },
    /// Show the identity's keys, devices and warnings
    Status,
}

pub fn run(node: &mut Node, command: IdentityCommand) -> Res<()> {
    match command {
        IdentityCommand::Rotate { next_key } => rotate(node, next_key),
        IdentityCommand::Status => status(node),
    }
}

pub fn key_log(node: &Node) -> Res<KeyLog> {
    node.store
        .key_log(&node.id)
        .map_err(err("database"))?
        .ok_or_else(|| "identity record missing from the database".into())
}

/// Tell the owner if someone else holds their next identity keys.
pub fn warn_if_compromised(node: &Node) -> Res<()> {
    if key_log(node)?.compromised() {
        eprintln!(
            "WARNING: this identity is compromised. Two conflicting key rotations exist, so \
             someone else holds its next keys. Posts signed under the disputed keys cannot be \
             trusted, and keys and certificates can no longer be changed."
        );
    }
    Ok(())
}

fn read_keys(path: &Path) -> Res<HybridKeypair> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let bytes = bytes
        .try_into()
        .map_err(|_| format!("{}: not a Web4 identity key file", path.display()))?;
    Ok(HybridKeypair::from_secret_bytes(&bytes))
}

/// The prepared next keys. A rotation writes the new file beside the old one,
/// then the database, then moves the new file into place. If it was interrupted
/// before the last step, finish that first.
fn next_keys(path: &Path, staged: &Path, commitment: &Hash) -> Res<HybridKeypair> {
    let fits = |k: &HybridKeypair| k.public().fingerprint() == *commitment;
    let keys = read_keys(path);
    if !keys.as_ref().is_ok_and(&fits)
        && let Ok(k) = read_keys(staged)
        && fits(&k)
    {
        std::fs::rename(staged, path).map_err(|e| format!("{}: {e}", path.display()))?;
        return Ok(k);
    }
    let keys = keys.map_err(|e| format!("cannot read the next identity keys: {e}"))?;
    if !fits(&keys) {
        return Err(format!("{} does not hold this identity's next keys", path.display()));
    }
    Ok(keys)
}

fn rotate(node: &mut Node, next_key: Option<PathBuf>) -> Res<()> {
    if node.identity_keys.is_none() {
        return Err(not_primary());
    }
    let path = next_key.unwrap_or_else(|| node.home.join("next-identity.key"));
    let mut staged = path.clone().into_os_string();
    staged.push(".new");
    let staged = PathBuf::from(staged);
    let log = key_log(node)?;
    let commitment = *log.current().map_err(err("rotate"))?.next;
    let new = next_keys(&path, &staged, &commitment)?;
    let after = HybridKeypair::generate().map_err(err("key generation"))?;
    // What the old keys sign from `created_at` on is void. One second from now keeps
    // what we signed up to this moment, such as a revocation just before this.
    let created_at = now().saturating_add(1);
    let rotation =
        Rotation::create(&log, &new, after.public(), created_at).map_err(err("rotate"))?;
    let before = node.store.devices(&node.id).map_err(err("database"))?;

    // The keys after this one must be safely on disk before the rotation exists:
    // without them the identity could never rotate again.
    if staged.exists() {
        // Left by a rotation that never happened, so nothing refers to these keys.
        std::fs::remove_file(&staged).map_err(|e| format!("{}: {e}", staged.display()))?;
    }
    write_secret(&staged, &after.secret_bytes()[..])?;
    node.store
        .transaction(|| {
            node.store.insert_rotation(&rotation.encode())?;
            node.store.set_local(K_IDENTITY, &new.secret_bytes()[..])
        })
        .map_err(err("store rotation"))?;
    std::fs::rename(&staged, &path).map_err(|e| format!("{}: {e}", path.display()))?;
    node.identity_keys = Some(new);
    renew_own(node)?;

    println!("rotated to key event {}", rotation.seq());
    eprintln!("New next-rotation keys: {} (move this file somewhere offline)", path.display());
    let devices = node.store.devices(&node.id).map_err(err("database"))?;
    // Dated after this rotation: made by a thief, or while a clock was wrong.
    for d in before {
        let name = format!("{} \"{}\"", fingerprint(&d.device), d.name);
        match devices.iter().find(|n| n.device == d.device) {
            None => eprintln!("WARNING: {name} has no valid certificate any more."),
            Some(n) if d.revoked_from.is_some() && n.revoked_from.is_none() => {
                eprintln!("WARNING: the revocation of {name} no longer counts; revoke it again.");
            }
            Some(_) => {}
        }
    }
    if devices.len() > 1 {
        eprintln!(
            "Other devices renew their certificates the next time they sync with this one \
             (see `web4 device list`)."
        );
    }
    Ok(())
}

fn status(node: &Node) -> Res<()> {
    let log = key_log(node)?;
    println!("identity:     {}", node.id);
    match log.current() {
        Ok(k) => println!("key event:    {}", k.seq),
        Err(_) => println!("key event:    disputed ({} known)", log.events().count()),
    }
    println!("compromised:  {}", if log.compromised() { "YES" } else { "no" });
    let held = if node.identity_keys.is_some() { "on this device" } else { "on another device" };
    println!("keys held:    {held}");
    println!("devices:");
    device::list(node)?;
    warn_if_compromised(node)
}
