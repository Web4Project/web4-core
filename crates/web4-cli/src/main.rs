//! `web4` — command-line program for the Web4 network.

mod device;
mod identity;

use clap::{Parser, Subcommand};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use web4_core::crypto::{DeviceKeypair, DevicePublicKey, HybridKeypair};
use web4_core::event::Event;
use web4_core::identity::{DEFAULT_CERT_VALIDITY, DeviceCert, IdentityId, Inception};
use web4_core::kind;
use web4_core::link::fingerprint;
use web4_core::store::{self, Store};
use web4_net::{lan, sync};

/// Web4: identity, posts and sync that keep working without the internet.
#[derive(Parser)]
#[command(name = "web4", version, about)]
struct Cli {
    /// Data directory [default: $WEB4_HOME, else $XDG_DATA_HOME/web4, else ~/.local/share/web4]
    #[arg(long, global = true, value_name = "DIR")]
    home: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create an identity and a device certificate for this device
    Init {
        /// Device name
        #[arg(long)]
        name: Option<String>,
    },
    /// Print this node's identity ID
    Id,
    /// Rotate this identity's keys, or show its state
    #[command(subcommand)]
    Identity(identity::IdentityCommand),
    /// Link, list, renew and revoke the devices of this identity
    #[command(subcommand)]
    Device(device::DeviceCommand),
    /// Publish a text post
    Post {
        /// The text
        text: String,
    },
    /// List posts, newest first
    Feed {
        /// How many posts to show
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// List Web4 peers found on the local network
    Peers {
        /// Seconds to listen
        #[arg(long, default_value_t = 3)]
        wait: u64,
    },
    /// Sync with peers found on the local network, or with one address
    Sync {
        /// Sync with this address instead of searching (e.g. 192.168.1.20:47470)
        #[arg(long, value_name = "IP:PORT")]
        peer: Option<SocketAddr>,
        /// Seconds to search for peers
        #[arg(long, default_value_t = 3)]
        wait: u64,
    },
    /// Stay online, advertise on the LAN and answer sync requests
    Serve {
        /// TCP port (0 picks a free one)
        #[arg(long, default_value_t = lan::DEFAULT_PORT)]
        port: u16,
        /// Do not advertise with mDNS (peers must use --peer)
        #[arg(long)]
        no_mdns: bool,
    },
    /// Testing only: corrupt the newest stored post to show tampering is detected
    /// (built only with the `test-tools` feature)
    #[cfg(feature = "test-tools")]
    #[command(hide = true)]
    DebugTamper,
}

type Res<T> = Result<T, String>;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("web4: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Unix time in seconds. Builds with `test-tools` can pretend it is another time.
fn now() -> u64 {
    #[cfg(feature = "test-tools")]
    if let Some(t) = std::env::var("WEB4_TEST_NOW").ok().and_then(|t| t.parse().ok()) {
        return t;
    }
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn err<E: std::fmt::Display>(ctx: &'static str) -> impl Fn(E) -> String {
    move |e| format!("{ctx}: {e}")
}

/// This node: its database and keys.
struct Node {
    store: Store,
    id: IdentityId,
    /// Only on the primary device. Without them nothing here can sign certificates.
    identity_keys: Option<HybridKeypair>,
    device: DeviceKeypair,
    home: PathBuf,
}

impl Node {
    /// This node's side of a sync happening now.
    fn local(&self) -> sync::Local<'_> {
        sync::Local {
            store: &self.store,
            id: self.id,
            device: Some(&self.device),
            identity_keys: self.identity_keys.as_ref(),
            now: now(),
        }
    }

    /// When the certificate this device uses now runs out.
    fn certified_until(&self) -> Res<Option<u64>> {
        let certs = self
            .store
            .certs_covering(&self.id, self.device.public().as_bytes(), now())
            .map_err(err("database"))?;
        Ok(certs.iter().map(|c| c.valid_until).max())
    }
}

const K_IDENTITY: &str = "identity_secret";
const K_DEVICE: &str = "device_secret";
const K_ID: &str = "identity_id";
const K_NAME: &str = "device_name";

fn open_store(home: &std::path::Path) -> Res<Store> {
    Store::open(&home.join("web4.sqlite")).map_err(err("cannot open database"))
}

fn load_identity_keys(store: &Store) -> Res<Option<HybridKeypair>> {
    let Some(k) = store.local(K_IDENTITY).map_err(err("database"))? else { return Ok(None) };
    let k = k.try_into().map_err(|_| "corrupt identity key")?;
    Ok(Some(HybridKeypair::from_secret_bytes(&k)))
}

fn load(home: PathBuf) -> Res<Node> {
    let store = open_store(&home)?;
    let get = |k| store.local(k).map_err(err("database")).and_then(|v| v.ok_or_else(not_init));
    if store.local(K_ID).map_err(err("database"))?.is_none()
        && store.local(K_DEVICE).map_err(err("database"))?.is_some()
    {
        return Err("linking is not finished; run `web4 device link-finish` \
                    with the primary device's answer"
            .into());
    }
    let id = IdentityId(get(K_ID)?.try_into().map_err(|_| "corrupt identity id")?);
    let identity_keys = load_identity_keys(&store)?;
    let device = DeviceKeypair::from_secret_bytes(
        &get(K_DEVICE)?.try_into().map_err(|_| "corrupt device key")?,
    );
    Ok(Node { store, id, identity_keys, device, home })
}

fn not_primary() -> String {
    "this device does not hold the identity keys; do this on the primary device".into()
}

fn not_init() -> String {
    "not initialised here; run `web4 init` first".into()
}

fn run(cli: Cli) -> Res<()> {
    let home = cli
        .home
        .or_else(store::default_dir)
        .ok_or("cannot find a data directory; use --home or set WEB4_HOME")?;
    match cli.command {
        Command::Init { name } => init(home, name),
        Command::Id => {
            println!("{}", load(home)?.id);
            Ok(())
        }
        Command::Identity(command) => identity::run(&mut load(home)?, command),
        Command::Device(command) => device::run(home, command),
        Command::Post { text } => post(&load(home)?, &text),
        Command::Feed { limit } => feed(&load(home)?, limit),
        Command::Peers { wait } => peers(wait),
        Command::Sync { peer, wait } => sync_cmd(&load(home)?, peer, wait),
        Command::Serve { port, no_mdns } => serve(&mut load(home)?, port, no_mdns),
        #[cfg(feature = "test-tools")]
        Command::DebugTamper => tamper(&load(home)?),
    }
}

fn init(home: PathBuf, name: Option<String>) -> Res<()> {
    let store = open_store(&home)?;
    if store.local(K_ID).map_err(err("database"))?.is_some() {
        return Err(format!("already initialised in {}", home.display()));
    }
    if store.local(K_DEVICE).map_err(err("database"))?.is_some() {
        return Err("this device asked to be linked to an identity; \
                    use another --home to create a separate one"
            .into());
    }
    let name = name.unwrap_or_else(default_device_name);
    let identity_keys = HybridKeypair::generate().map_err(err("key generation"))?;
    let next_keys = HybridKeypair::generate().map_err(err("key generation"))?;
    let inception =
        Inception::create(&identity_keys, next_keys.public()).map_err(err("inception"))?;
    let id = inception.id();
    let device = DeviceKeypair::generate().map_err(err("key generation"))?;

    // The next identity keys are only needed for `web4 identity rotate`. They
    // belong offline, so they go into a separate owner-only file.
    let next_path = home.join("next-identity.key");
    write_secret(&next_path, &next_keys.secret_bytes()[..])?;

    store.insert_inception(&inception.encode()).map_err(err("store inception"))?;
    store.set_local(K_IDENTITY, &identity_keys.secret_bytes()[..]).map_err(err("database"))?;
    store.set_local(K_DEVICE, &device.secret_bytes()[..]).map_err(err("database"))?;
    store.set_local(K_NAME, name.as_bytes()).map_err(err("database"))?;
    store.set_local(K_ID, &id.0).map_err(err("database"))?;
    let node = Node { store, id, identity_keys: Some(identity_keys), device, home };
    let cert = renew_own(&node)?;

    println!("{id}");
    eprintln!(
        "Created identity for device \"{name}\" (certificate valid until {}).",
        fmt_time(cert.valid_until)
    );
    eprintln!("Data: {}", node.home.display());
    eprintln!("Next-rotation keys: {} (move this file somewhere offline)", next_path.display());
    Ok(())
}

fn default_device_name() -> String {
    let name = std::fs::read_to_string("/etc/hostname")
        .ok()
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_default();
    let name: String = name.trim().chars().filter(|c| !c.is_control()).take(64).collect();
    if name.is_empty() { "device".into() } else { name }
}

fn write_secret(path: &std::path::Path, data: &[u8]) -> Res<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(data).and_then(|()| f.sync_all()).map_err(|e| format!("{}: {e}", path.display()))
}

/// Sign and store a certificate for one of our identity's devices.
fn certify(node: &Node, device: &DevicePublicKey, name: &str, valid_from: u64) -> Res<DeviceCert> {
    let keys = node
        .identity_keys
        .as_ref()
        .ok_or("this device does not hold the identity keys and cannot sign certificates")?;
    let revoked = node.store.revoked_from(&node.id, device.as_bytes()).map_err(err("database"))?;
    if revoked.is_some() {
        return Err("this device was revoked; revocations are permanent".into());
    }
    let log = node
        .store
        .key_log(&node.id)
        .map_err(err("database"))?
        .ok_or("identity record missing from the database")?;
    let cert = DeviceCert::issue(keys, &log, device, name, valid_from, DEFAULT_CERT_VALIDITY)
        .map_err(err("certificate"))?;
    node.store.insert_cert(&cert.encode()).map_err(err("store certificate"))?;
    Ok(cert)
}

/// Issue a new certificate for this device.
fn renew_own(node: &Node) -> Res<DeviceCert> {
    let name = node.store.local(K_NAME).map_err(err("database"))?.unwrap_or_default();
    certify(node, node.device.public(), &String::from_utf8_lossy(&name), now())
}

/// Make sure a certificate covers this moment. The primary device renews its own
/// when less than a day is left; a linked device has to ask for a new one.
fn ensure_certified(node: &Node) -> Res<()> {
    let t = now();
    let device = node.device.public().as_bytes();
    if let Some(from) = node.store.revoked_from(&node.id, device).map_err(err("database"))?
        && t >= from
    {
        return Err(format!("this device was revoked from {}", fmt_time(from)));
    }
    let until = node.certified_until()?;
    let expiring = until.is_none_or(|u| t.saturating_add(24 * 3600) >= u);
    if expiring && node.identity_keys.is_some() {
        eprintln!("Renewing device certificate.");
        renew_own(node)?;
    } else if let (true, Some(u)) = (expiring, until) {
        eprintln!(
            "This device's certificate expires {}; sync with the primary device or run \
             `web4 device renew`.",
            fmt_time(u)
        );
    } else if until.is_none() {
        return Err("this device has no certificate valid right now; run `web4 device renew` \
                    and approve it on the primary device"
            .into());
    }
    Ok(())
}

fn post(node: &Node, text: &str) -> Res<()> {
    // Make sure a certificate covers this moment (renews it when needed). The
    // chain belongs to the device key, so renewal continues the same chain.
    ensure_certified(node)?;
    let device = *node.device.public().as_bytes();
    let head = node.store.chain_head(&device).map_err(err("database"))?;
    let ev = Event {
        author: node.id,
        device,
        seq: head.map_or(0, |(s, _)| s + 1),
        prev: head.map(|(_, id)| id),
        created_at: now(),
        kind: kind::TEXT_NOTE,
        tags: vec![],
        content: text.as_bytes().to_vec(),
    }
    .sign(&node.device)
    .map_err(err("sign"))?;
    node.store.insert_event(ev.wire()).map_err(err("store"))?;
    println!("posted {}", hex(&ev.id()[..8]));
    Ok(())
}

fn feed(node: &Node, limit: usize) -> Res<()> {
    identity::warn_if_compromised(node)?;
    let items = node.store.feed(limit).map_err(err("database"))?;
    if items.is_empty() {
        println!("(no posts yet)");
    }
    for item in items {
        let who = if item.author == node.id { "you".to_owned() } else { item.author.short() };
        let status = match &item.verified {
            Ok(()) => "verified".to_owned(),
            Err(e) => format!("REJECTED ({e})"),
        };
        let text = if item.verified.is_ok() { item.text.as_str() } else { "" };
        println!("{}  {:<18} {:<10} {}", fmt_time(item.created_at), who, status, text);
    }
    Ok(())
}

fn peers(wait: u64) -> Res<()> {
    let found = lan::discover(Duration::from_secs(wait), 0).map_err(err("mDNS"))?;
    if found.is_empty() {
        println!("(no peers found)");
    }
    for p in found {
        let id = p.identity.map_or_else(|| "(unknown identity)".to_owned(), |i| i.to_string());
        let addrs: Vec<String> = p.addrs.iter().map(ToString::to_string).collect();
        println!("{id}  {}", addrs.join(" "));
    }
    Ok(())
}

fn sync_cmd(node: &Node, peer: Option<SocketAddr>, wait: u64) -> Res<()> {
    let me = fingerprint(node.device.public().as_bytes());
    let targets: Vec<(String, Vec<SocketAddr>)> = match peer {
        Some(addr) => vec![(addr.to_string(), vec![addr])],
        None => {
            let found = lan::discover(Duration::from_secs(wait), 0).map_err(err("mDNS"))?;
            found
                .into_iter()
                // Skip our own `web4 serve`, but not our identity's other devices.
                .filter(|p| p.identity != Some(node.id) || p.device.as_ref() != Some(&me))
                .map(|p| (p.identity.map_or_else(|| "peer".into(), |i| i.short()), p.addrs))
                .collect()
        }
    };
    if targets.is_empty() {
        return Err("no peers found; is `web4 serve` running on another device? \
                    You can also use --peer IP:PORT"
            .into());
    }
    let mut ok = 0;
    let before = node.certified_until()?;
    for (label, addrs) in targets {
        let Some(mut ch) = addrs.iter().find_map(|a| lan::connect(*a).ok()) else {
            eprintln!("{label}: unreachable");
            continue;
        };
        match sync::initiate(&node.local(), &mut ch) {
            Ok(r) => {
                ok += 1;
                let who = r.peer.map_or(label, |p| p.short());
                println!("{}", report_line(&who, &r));
                print_renewal(&r);
            }
            Err(e) => eprintln!("{label}: sync failed: {e}"),
        }
    }
    if let Some(until) = node.certified_until()?.filter(|u| before.is_some_and(|b| *u > b)) {
        println!("this device's certificate was renewed until {}", fmt_time(until));
    }
    identity::warn_if_compromised(node)?;
    if ok == 0 { Err("sync failed with every peer".into()) } else { Ok(()) }
}

fn report_line(who: &str, r: &sync::SyncReport) -> String {
    let mut s = format!("synced with {who}: sent {}, received {}", r.sent, r.received);
    if r.rejected > 0 {
        s += &format!(", REJECTED {}", r.rejected);
    }
    if r.forks > 0 {
        s += &format!(", forks {}", r.forks);
    }
    s
}

/// The primary device's log of automatic renewals.
fn print_renewal(r: &sync::SyncReport) {
    if let Some(cert) = &r.renewed {
        println!(
            "{}: renewed the certificate of \"{}\" ({}) until {}",
            fmt_time(now()),
            cert.name,
            fingerprint(cert.device.as_bytes()),
            fmt_time(cert.valid_until)
        );
    }
    if let Some(e) = &r.renewal_refused {
        println!("{}: refused to renew a device's certificate: {e}", fmt_time(now()));
    }
}

fn serve(node: &mut Node, port: u16, no_mdns: bool) -> Res<()> {
    let listener = lan::listen(port).map_err(err("listen"))?;
    let port = listener.local_addr().map_err(err("listen"))?.port();
    let _advert = if no_mdns {
        None
    } else {
        match lan::Advertiser::start(&node.id, &fingerprint(node.device.public().as_bytes()), port)
        {
            Ok(a) => Some(a),
            Err(e) => {
                eprintln!("mDNS advertising failed ({e}); peers must use --peer");
                None
            }
        }
    };
    println!("serving {} on port {port}", node.id.short());
    loop {
        match lan::accept(&listener) {
            Ok((mut ch, addr)) => {
                // `web4 identity rotate` may have replaced them since the last sync.
                node.identity_keys = load_identity_keys(&node.store)?;
                match sync::respond(&node.local(), &mut ch) {
                    Ok(r) => {
                        let who = r.peer.map_or("peer".into(), |p| p.short());
                        println!("{} ({addr})", report_line(&who, &r));
                        print_renewal(&r);
                    }
                    Err(e) => eprintln!("{addr}: sync failed: {e}"),
                }
            }
            Err(e) => eprintln!("accept failed: {e}"),
        }
    }
}

#[cfg(feature = "test-tools")]
fn tamper(node: &Node) -> Res<()> {
    let items = node.store.feed(1).map_err(err("database"))?;
    let item = items.first().ok_or("no posts to tamper with")?;
    let mut wire = node.store.event_wire(&item.id).map_err(err("database"))?.ok_or("missing")?;
    // Flip one bit in the last content byte (just before the 66-byte signature).
    let n = wire.len();
    wire[n - 67] ^= 0x01;
    node.store
        .raw_execute("UPDATE events SET wire = ?1 WHERE id = ?2", (&wire, &item.id[..]))
        .map_err(err("database"))?;
    println!("tampered with post {}", hex(&item.id[..8]));
    Ok(())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `YYYY-MM-DD HH:MM UTC` without a date library (days-to-civil, H. Hinnant).
fn fmt_time(t: u64) -> String {
    let days = (t / 86_400) as i64;
    let secs = t % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", secs / 3600, secs / 60 % 60)
}

/// Parse Unix seconds, `YYYY-MM-DD` or `YYYY-MM-DD HH:MM` (UTC).
fn parse_time(s: &str) -> Res<u64> {
    let bad = || format!("\"{s}\" is not a time; use e.g. \"2027-01-15 08:00\" (UTC)");
    if let Ok(t) = s.parse() {
        return Ok(t);
    }
    let (date, time) = s.split_once([' ', 'T']).unwrap_or((s, "00:00"));
    let numbers = |s: &str, sep| {
        s.split(sep).map(str::parse::<i64>).collect::<Result<Vec<_>, _>>().map_err(|_| bad())
    };
    let (&[y, m, d], &[hour, min]) = (&numbers(date, '-')?[..], &numbers(time, ':')?[..]) else {
        return Err(bad());
    };
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return Err(bad());
    }
    // Days from civil, the inverse of `fmt_time`.
    let y = if m <= 2 { y - 1 } else { y };
    let (era, yoe) = (y.div_euclid(400), y.rem_euclid(400));
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    let t = u64::try_from(days * 86_400 + hour * 3600 + min * 60).map_err(|_| bad())?;
    // Refuses dates like 31 February and times like 25:00.
    let same = fmt_time(t) == format!("{date} {hour:02}:{min:02} UTC");
    if same { Ok(t) } else { Err(bad()) }
}

#[cfg(test)]
mod tests {
    use super::{fmt_time, parse_time};

    #[test]
    fn parses_dates() {
        for t in [0, 951_782_400, 1_800_000_000, 4_107_542_340] {
            let s = fmt_time(t);
            assert_eq!(parse_time(s.strip_suffix(" UTC").unwrap()), Ok(t), "{s}");
        }
        assert_eq!(parse_time("2027-01-15T08:00"), Ok(1_800_000_000));
        assert_eq!(parse_time("2027-01-15"), Ok(1_799_971_200));
        assert_eq!(parse_time("1800000000"), Ok(1_800_000_000));
        for bad in ["", "yesterday", "2027-02-31", "2027-13-01", "2027-01-15 25:00", "2027-1", "-5"]
        {
            assert!(parse_time(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn formats_dates() {
        assert_eq!(fmt_time(0), "1970-01-01 00:00 UTC");
        assert_eq!(fmt_time(951_782_400), "2000-02-29 00:00 UTC");
        assert_eq!(fmt_time(1_800_000_000), "2027-01-15 08:00 UTC");
        assert_eq!(fmt_time(4_107_542_399), "2100-02-28 23:59 UTC");
    }
}
