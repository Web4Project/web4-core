//! `web4 device …`: link devices to one identity and renew their certificates
//! (spec 3.7), and revoke them (spec 3.6).

use crate::{
    K_DEVICE, K_ID, K_IDENTITY, K_NAME, Node, Res, certify, default_device_name, err, fmt_time,
    hex, identity::key_log, load, not_primary, now, open_store, parse_time,
};
use clap::{Subcommand, ValueEnum};
use std::io::{BufRead, Read, Write};
use std::path::PathBuf;
use web4_core::crypto::{DeviceKeypair, DevicePublicKey};
use web4_core::identity::IdentityId;
use web4_core::link::{LinkRequest, LinkResponse, fingerprint};
use web4_core::renew::CLOCK_SLACK;
use web4_core::revocation::Revocation;
use web4_core::store::{DeviceInfo, Store};

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Switch {
    On,
    Off,
}

#[derive(Subcommand)]
pub enum DeviceCommand {
    /// New device: print a link request to approve on the primary device
    LinkRequest {
        /// Name for this device
        #[arg(long)]
        name: Option<String>,
    },
    /// Primary device: approve a link or renewal request and print the answer
    Approve {
        /// The w4link1… string from the other device (`-` reads standard input)
        request: String,
        /// Don't ask for confirmation
        #[arg(long)]
        yes: bool,
    },
    /// New device: finish linking with the primary device's answer
    LinkFinish {
        /// The w4cert1… string from the primary device (`-` reads standard input)
        response: String,
    },
    /// List this identity's devices
    List,
    /// Let a device renew its certificate by itself when it syncs with this one, or
    /// not (primary device only; on for every device approved here)
    AutoRenew {
        /// Name, fingerprint or key of the device
        device: String,
        /// Switch it on or off
        state: Switch,
    },
    /// Renew a device certificate by hand
    ///
    /// On the primary device: renews it, or the DEVICE named. On a linked device:
    /// prints a renewal request to approve on the primary device.
    Renew {
        /// Name, fingerprint or key of another device (primary device only)
        device: Option<String>,
    },
    /// Cut off a lost or stolen device for good (primary device only)
    Revoke {
        /// Name, fingerprint or key of the device
        device: String,
        /// Short explanation, visible to everyone
        #[arg(long, default_value = "unspecified")]
        reason: String,
        /// Reject the device's posts from this time on: Unix seconds or
        /// "YYYY-MM-DD HH:MM" in UTC [default: now]
        #[arg(long, value_name = "TIME")]
        from: Option<String>,
    },
}

pub fn run(home: PathBuf, command: DeviceCommand) -> Res<()> {
    match command {
        DeviceCommand::LinkRequest { name } => link_request(home, name),
        DeviceCommand::Approve { request, yes } => approve(&load(home)?, &request, yes),
        DeviceCommand::LinkFinish { response } => link_finish(home, &response),
        DeviceCommand::List => list(&load(home)?),
        DeviceCommand::AutoRenew { device, state } => auto_renew(&load(home)?, &device, state),
        DeviceCommand::Renew { device } => renew(&load(home)?, device.as_deref()),
        DeviceCommand::Revoke { device, reason, from } => {
            revoke(&load(home)?, &device, &reason, from.as_deref())
        }
    }
}

/// The argument itself, or standard input for `-` (link strings can be too long
/// for a command line on some systems).
fn argument(arg: &str) -> Res<String> {
    if arg != "-" {
        return Ok(arg.to_owned());
    }
    let mut s = String::new();
    let limit = web4_core::link::MAX_STRING as u64 + 1024;
    std::io::stdin().lock().take(limit).read_to_string(&mut s).map_err(err("standard input"))?;
    Ok(s)
}

fn print_request(store: &Store, device: &DeviceKeypair) -> Res<()> {
    let name = store.local(K_NAME).map_err(err("database"))?.unwrap_or_default();
    let name = String::from_utf8_lossy(&name).into_owned();
    let request = LinkRequest { device: *device.public(), name };
    println!("{}", request.to_bech32().map_err(err("link request"))?);
    eprintln!(
        "Device \"{}\", fingerprint {}",
        request.name,
        fingerprint(device.public().as_bytes())
    );
    eprintln!("On the primary device run:  web4 device approve <the line above>");
    eprintln!("Then run here:              web4 device link-finish <its answer>");
    Ok(())
}

fn link_request(home: PathBuf, name: Option<String>) -> Res<()> {
    let store = open_store(&home)?;
    let get = |k| store.local(k).map_err(err("database"));
    if get(K_IDENTITY)?.is_some() {
        return Err("this device already has its own identity; use another --home to link".into());
    }
    if get(K_ID)?.is_some() {
        return Err("this device is already linked; use `web4 device renew`".into());
    }
    // Asking again repeats the same request, so an answer already on its way fits.
    let device = match get(K_DEVICE)? {
        Some(secret) => {
            DeviceKeypair::from_secret_bytes(&secret.try_into().map_err(|_| "corrupt device key")?)
        }
        None => {
            let device = DeviceKeypair::generate().map_err(err("key generation"))?;
            store.set_local(K_DEVICE, &device.secret_bytes()[..]).map_err(err("database"))?;
            device
        }
    };
    if name.is_some() || get(K_NAME)?.is_none() {
        let name = name.unwrap_or_else(default_device_name);
        store.set_local(K_NAME, name.as_bytes()).map_err(err("database"))?;
    }
    print_request(&store, &device)
}

fn confirm(question: &str) -> Res<bool> {
    eprint!("{question} [y/N] ");
    std::io::stderr().flush().map_err(err("terminal"))?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).map_err(err("standard input"))?;
    Ok(matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
}

/// Certify another device and print the answer for it.
fn answer(node: &Node, device: &DevicePublicKey, name: &str) -> Res<()> {
    let cert = certify(node, device, name, now().saturating_sub(CLOCK_SLACK))?;
    node.store.approve_device(device.as_bytes()).map_err(err("database"))?;
    let response = LinkResponse {
        cert,
        inception: node
            .store
            .inception_wire(&node.id)
            .map_err(err("database"))?
            .ok_or("identity record missing from the database")?,
        rotations: node.store.rotation_wires(&node.id).map_err(err("database"))?,
    };
    println!("{}", response.to_bech32().map_err(err("link response"))?);
    eprintln!("Certificate valid until {}.", fmt_time(response.cert.valid_until));
    Ok(())
}

fn approve(node: &Node, request: &str, yes: bool) -> Res<()> {
    if node.identity_keys.is_none() {
        return Err(not_primary());
    }
    if request == "-" && !yes {
        return Err("reading the request from standard input needs --yes".into());
    }
    let request = LinkRequest::from_bech32(&argument(request)?).map_err(err("link request"))?;
    let key = request.device.as_bytes();
    let known = devices(node)?.into_iter().any(|d| d.device == *key);
    eprintln!("Device name:  {}", request.name);
    eprintln!("Fingerprint:  {}", fingerprint(key));
    eprintln!("Request:      {}", if known { "renew this device" } else { "link a NEW device" });
    if !yes && !confirm("Is this the fingerprint shown on that device, and do you approve?")? {
        return Err("not approved".into());
    }
    answer(node, &request.device, &request.name)
}

fn link_finish(home: PathBuf, response: &str) -> Res<()> {
    let store = open_store(&home)?;
    let get = |k| store.local(k).map_err(err("database"));
    let secret = get(K_DEVICE)?.ok_or("run `web4 device link-request` on this device first")?;
    let device =
        DeviceKeypair::from_secret_bytes(&secret.try_into().map_err(|_| "corrupt device key")?);
    let r = LinkResponse::from_bech32(&argument(response)?, device.public())
        .map_err(err("link response"))?;
    let id = r.identity();
    let linked = get(K_ID)?;
    if linked.as_ref().is_some_and(|old| old[..] != id.0) {
        return Err("this answer is for a different identity than the one linked here".into());
    }
    let t = now();
    if t >= r.cert.valid_until {
        return Err("this certificate has already expired; ask for a new one \
                    (or check this device's clock)"
            .into());
    }
    store.insert_inception(&r.inception).map_err(err("store identity"))?;
    for w in &r.rotations {
        store.insert_rotation(w).map_err(err("store key event"))?;
    }
    store.insert_cert(&r.cert.encode()).map_err(err("store certificate"))?;
    store.set_local(K_NAME, r.cert.name.as_bytes()).map_err(err("database"))?;
    store.set_local(K_ID, &id.0).map_err(err("database"))?;
    println!("{id}");
    eprintln!(
        "{} \"{}\"; certificate valid until {}.",
        if linked.is_some() { "Renewed" } else { "Linked as" },
        r.cert.name,
        fmt_time(r.cert.valid_until)
    );
    if t < r.cert.valid_from {
        eprintln!(
            "This device's clock is behind the primary device's; posting works once it catches up."
        );
    }
    Ok(())
}

fn devices(node: &Node) -> Res<Vec<DeviceInfo>> {
    node.store.devices(&node.id).map_err(err("database"))
}

/// Find one of `id`'s devices by name, fingerprint or key.
fn find_device(store: &Store, id: &IdentityId, which: &str) -> Res<DeviceInfo> {
    let mut found: Vec<DeviceInfo> = store.devices(id).map_err(err("database"))?;
    found.retain(|d| {
        d.name == which
            || fingerprint(&d.device).eq_ignore_ascii_case(which)
            || hex(&d.device).eq_ignore_ascii_case(which)
    });
    match found.len() {
        0 => Err(format!("no device \"{which}\"; see `web4 device list`")),
        1 => Ok(found.remove(0)),
        _ => Err(format!("several devices match \"{which}\"; use the fingerprint instead")),
    }
}

pub fn list(node: &Node) -> Res<()> {
    let t = now();
    let log = key_log(node)?;
    let current = log.current().map(|k| *k.id).ok();
    for d in devices(node)? {
        let status = match d.revoked_from {
            Some(r) => format!("REVOKED from {}", fmt_time(r)),
            None if t >= d.valid_until => format!("EXPIRED {}", fmt_time(d.valid_until)),
            None => format!("valid until {}", fmt_time(d.valid_until)),
        };
        let this =
            if d.device == *node.device.public().as_bytes() { "  (this device)" } else { "" };
        let old = if d.revoked_from.is_none() && current.is_some_and(|k| k != d.key_event_id) {
            ", signed by earlier identity keys"
        } else {
            ""
        };
        let mut auto = String::new();
        if node.identity_keys.is_some() && this.is_empty() && d.revoked_from.is_none() {
            auto += match d.auto_renew {
                Some(true) => ", auto-renew on",
                Some(false) => ", auto-renew off",
                None => ", auto-renew off (not approved on this device)",
            };
            if let Some(t) = d.last_auto_renewal {
                auto += &format!(", last auto-renewed {}", fmt_time(t));
            }
        }
        println!("{}  {:<20} {status}{old}{auto}{this}", fingerprint(&d.device), d.name);
    }
    Ok(())
}

fn auto_renew(node: &Node, which: &str, state: Switch) -> Res<()> {
    if node.identity_keys.is_none() {
        return Err(not_primary());
    }
    let d = find_device(&node.store, &node.id, which)?;
    if d.device == *node.device.public().as_bytes() {
        return Err("this device holds the identity keys and always renews itself".into());
    }
    if d.revoked_from.is_some() {
        return Err("this device was revoked; revocations are permanent".into());
    }
    let on = state == Switch::On;
    node.store.set_auto_renew(&d.device, on).map_err(err("database"))?;
    println!("auto-renew {} for \"{}\"", if on { "on" } else { "off" }, d.name);
    if !on {
        eprintln!("To cut the device off right away: web4 device revoke {which}");
    }
    Ok(())
}

fn renew(node: &Node, which: Option<&str>) -> Res<()> {
    let own = *node.device.public().as_bytes();
    let other = match which {
        Some(w) => Some(find_device(&node.store, &node.id, w)?).filter(|d| d.device != own),
        None => None,
    };
    match (node.identity_keys.is_some(), other) {
        (false, Some(_)) => Err(not_primary()),
        (false, None) => print_request(&node.store, &node.device),
        (true, None) => {
            let cert = crate::renew_own(node)?;
            println!("renewed until {}", fmt_time(cert.valid_until));
            Ok(())
        }
        (true, Some(d)) => {
            let key = DevicePublicKey::from_bytes(&d.device).map_err(err("device key"))?;
            answer(node, &key, &d.name)?;
            eprintln!("\"{}\" also receives it the next time it syncs with this device.", d.name);
            Ok(())
        }
    }
}

fn revoke(node: &Node, which: &str, reason: &str, from: Option<&str>) -> Res<()> {
    let keys = node.identity_keys.as_ref().ok_or_else(not_primary)?;
    let d = find_device(&node.store, &node.id, which)?;
    if d.device == *node.device.public().as_bytes() {
        return Err("this is the device you are using; it holds the identity keys, so revoking \
                    it would not stop a thief"
            .into());
    }
    let from = from.map_or_else(|| Ok(now()), parse_time)?;
    if let Some(since) = d.revoked_from.filter(|since| *since <= from) {
        return Err(format!("already revoked from {}", fmt_time(since)));
    }
    if reason.chars().any(char::is_control) {
        return Err("the reason has control characters".into());
    }
    let key = DevicePublicKey::from_bytes(&d.device).map_err(err("device key"))?;
    let revocation = Revocation::create(keys, &key_log(node)?, now(), &key, from, reason)
        .map_err(err("revocation"))?;
    node.store.insert_revocation(&revocation.encode()).map_err(err("store revocation"))?;
    println!("revoked {} \"{}\" from {}", fingerprint(&d.device), d.name, fmt_time(from));
    eprintln!("Other nodes learn this when they sync. It cannot be undone.");
    Ok(())
}
