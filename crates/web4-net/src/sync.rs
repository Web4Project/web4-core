//! Chain-head sync (spec 6.1).
//!
//! Each device key writes one chain, so two nodes only need to compare the
//! highest event they hold per chain ("heads": device key, `seq`, event id) and
//! send the rest. Our events *at* the peer's head `seq` that the peer lacks are
//! sent too, so a fork (two events with the same device and `seq`) is noticed and
//! both sides keep it as evidence. The order is fixed so neither side ever writes
//! while the other is also writing:
//!
//! 1. Initiator → `Hello`, `Heads`
//! 2. Responder → `Hello`, `Heads`, then everything the initiator is missing
//!    (`Records` first, then `Events` in `seq` order), then `Done`
//! 3. Initiator → everything the responder is missing, then `Done`
//! 4. Responder → `Done` once everything is stored, so when [`initiate`] returns
//!    successfully both sides have committed the transfer
//!
//! Key rotations and device revocations matter even when no events are missing, so
//! each side also sends every one it holds. They are rare and small (4 to 6 KB),
//! and cheap for a peer that already has them. Two devices of the *same* identity
//! also exchange their newest certificates, which delivers renewals.
//!
//! Every received record is fully validated before it is stored. Invalid ones
//! are counted and skipped; the rest of the sync carries on.

use crate::proto::{Channel, MAX_FRAME, Message, PROTOCOL_VERSION};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io;
use web4_core::crypto::Hash;
use web4_core::identity::IdentityId;
use web4_core::store::{Inserted, Store};

/// What a sync did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// The peer's identity (from its `Hello`).
    pub peer: Option<IdentityId>,
    /// Events we sent.
    pub sent: usize,
    /// New events we stored.
    pub received: usize,
    /// Events we already had.
    pub duplicates: usize,
    /// Events stored as fork evidence.
    pub forks: usize,
    /// Records or events we refused.
    pub rejected: usize,
}

/// Why a sync stopped.
#[derive(Debug)]
pub enum SyncError {
    /// The connection failed.
    Io(io::Error),
    /// The peer broke the protocol.
    Protocol(&'static str),
    /// Our own database failed.
    Store(web4_core::Error),
}

impl std::fmt::Display for SyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SyncError::Io(e) => write!(f, "connection: {e}"),
            SyncError::Protocol(s) => write!(f, "protocol: {s}"),
            SyncError::Store(e) => write!(f, "store: {e}"),
        }
    }
}

impl std::error::Error for SyncError {}

impl From<io::Error> for SyncError {
    fn from(e: io::Error) -> Self {
        SyncError::Io(e)
    }
}

impl From<web4_core::Error> for SyncError {
    fn from(e: web4_core::Error) -> Self {
        SyncError::Store(e)
    }
}

/// Run a sync as the side that opened the connection.
pub fn initiate(
    store: &Store,
    me: &IdentityId,
    ch: &mut impl Channel,
) -> Result<SyncReport, SyncError> {
    let mut report = SyncReport::default();
    ch.send(&Message::Hello { version: PROTOCOL_VERSION, identity: *me })?;
    ch.send(&Message::Heads(store.heads()?))?;
    report.peer = Some(expect_hello(ch)?);
    let theirs = expect_heads(ch)?;
    receive(store, ch, &mut report)?;
    send_missing(store, me, ch, &theirs, &mut report)?;
    match ch.recv()? {
        Message::Done => Ok(report),
        _ => Err(SyncError::Protocol("expected final Done")),
    }
}

/// Run a sync as the side that accepted the connection.
pub fn respond(
    store: &Store,
    me: &IdentityId,
    ch: &mut impl Channel,
) -> Result<SyncReport, SyncError> {
    let mut report = SyncReport { peer: Some(expect_hello(ch)?), ..SyncReport::default() };
    let theirs = expect_heads(ch)?;
    ch.send(&Message::Hello { version: PROTOCOL_VERSION, identity: *me })?;
    ch.send(&Message::Heads(store.heads()?))?;
    send_missing(store, me, ch, &theirs, &mut report)?;
    receive(store, ch, &mut report)?;
    ch.send(&Message::Done)?;
    Ok(report)
}

fn expect_hello(ch: &mut impl Channel) -> Result<IdentityId, SyncError> {
    match ch.recv()? {
        Message::Hello { version: PROTOCOL_VERSION, identity } => Ok(identity),
        Message::Hello { .. } => Err(SyncError::Protocol("unsupported protocol version")),
        _ => Err(SyncError::Protocol("expected Hello")),
    }
}

/// The peer's heads: per device, its highest `seq` and the event ids it holds there.
type PeerHeads = HashMap<Hash, (u64, HashSet<Hash>)>;

fn expect_heads(ch: &mut impl Channel) -> Result<PeerHeads, SyncError> {
    match ch.recv()? {
        Message::Heads(h) => {
            let mut heads = PeerHeads::new();
            for (device, seq, id) in h {
                let entry = heads.entry(device).or_insert((seq, HashSet::new()));
                if seq > entry.0 {
                    *entry = (seq, HashSet::new());
                }
                if seq == entry.0 {
                    entry.1.insert(id);
                }
            }
            Ok(heads)
        }
        _ => Err(SyncError::Protocol("expected Heads")),
    }
}

/// Send everything the peer lacks according to its heads, then `Done`.
fn send_missing(
    store: &Store,
    me: &IdentityId,
    ch: &mut impl Channel,
    theirs: &PeerHeads,
    report: &mut SyncReport,
) -> Result<(), SyncError> {
    // Per chain: everything above the peer's head, plus our events *at* the peer's
    // head seq that the peer does not have (a fork), so it is detected and kept.
    let mut tops: Vec<(Hash, u64)> = Vec::new();
    for (device, seq, _) in store.heads()? {
        if tops.last().is_none_or(|(d, _)| *d != device) {
            tops.push((device, seq));
        }
    }
    let mut authors = BTreeSet::new();
    let mut plan: Vec<(Hash, IdentityId, Vec<Vec<u8>>)> = Vec::new();
    for (device, top) in tops {
        let events: Vec<Vec<u8>> = match theirs.get(&device) {
            None => {
                store.relayable_events_from(&device, 0)?.into_iter().map(|(_, _, w)| w).collect()
            }
            Some((seq, _)) if *seq > top => continue,
            Some((seq, ids)) => store
                .relayable_events_from(&device, *seq)?
                .into_iter()
                .filter(|(s, id, _)| *s > *seq || !ids.contains(id))
                .map(|(_, _, w)| w)
                .collect(),
        };
        if events.is_empty() {
            continue;
        }
        let Some(author) = store.chain_author(&device)? else { continue };
        authors.insert(author);
        plan.push((device, author, events));
    }

    // Identities, key events, certificates, events: each depends on the one before.
    let amended = store.amended_identities()?;
    let mut rotations = Vec::new();
    let mut revocations = Vec::new();
    for id in &amended {
        rotations.extend(store.rotation_wires(id)?);
        revocations.extend(store.revocation_wires(id)?);
    }
    // These are useless without their identity's inception. The peer has that
    // already if it holds a chain from the identity, or is the identity.
    let mut known: HashSet<IdentityId> = report.peer.into_iter().collect();
    for device in theirs.keys() {
        known.extend(store.chain_author(device)?);
    }
    authors.extend(amended.into_iter().filter(|id| !known.contains(id)));
    let mut inceptions = Vec::new();
    for a in &authors {
        inceptions.extend(store.inception_wire(a)?);
    }
    let mut certs = Vec::new();
    for (device, author, _) in &plan {
        certs.extend(store.cert_wires_for(author, device)?);
    }
    if report.peer == Some(*me) {
        // Two devices of one identity: this is how a renewed certificate reaches
        // the device it is for.
        certs.extend(store.newest_cert_wires(me)?);
    }
    let records = |inceptions, key_events, certs, revocations| Message::Records {
        inceptions,
        key_events,
        certs,
        revocations,
    };
    send_chunked(ch, inceptions, |b| records(b, vec![], vec![], vec![]))?;
    send_chunked(ch, rotations, |b| records(vec![], b, vec![], vec![]))?;
    send_chunked(ch, certs, |b| records(vec![], vec![], b, vec![]))?;
    send_chunked(ch, revocations, |b| records(vec![], vec![], vec![], b))?;
    for (_, _, events) in plan {
        report.sent += events.len();
        send_chunked(ch, events, Message::Events)?;
    }
    ch.send(&Message::Done)?;
    Ok(())
}

/// Send `items` in as few messages as fit under the frame limit.
fn send_chunked(
    ch: &mut impl Channel,
    items: Vec<Vec<u8>>,
    wrap: impl Fn(Vec<Vec<u8>>) -> Message,
) -> io::Result<()> {
    const BUDGET: usize = MAX_FRAME - 1024; // room for headers
    let mut batch = Vec::new();
    let mut size = 0;
    for item in items {
        let cost = item.len() + 9;
        if !batch.is_empty() && size + cost > BUDGET {
            ch.send(&wrap(std::mem::take(&mut batch)))?;
            size = 0;
        }
        size += cost;
        batch.push(item);
    }
    if !batch.is_empty() {
        ch.send(&wrap(batch))?;
    }
    Ok(())
}

/// Store everything the peer sends until its `Done`.
fn receive(store: &Store, ch: &mut impl Channel, report: &mut SyncReport) -> Result<(), SyncError> {
    loop {
        match ch.recv()? {
            Message::Records { inceptions, key_events, certs, revocations } => {
                for w in inceptions {
                    if store.insert_inception(&w).is_err() {
                        report.rejected += 1;
                    }
                }
                for w in key_events {
                    if store.insert_rotation(&w).is_err() {
                        report.rejected += 1;
                    }
                }
                for w in certs {
                    if store.insert_cert(&w).is_err() {
                        report.rejected += 1;
                    }
                }
                for w in revocations {
                    if store.insert_revocation(&w).is_err() {
                        report.rejected += 1;
                    }
                }
            }
            Message::Events(events) => {
                // One database transaction per message (a frame holds up to 1 MiB).
                for result in store.insert_events(&events)? {
                    match result {
                        Ok(Inserted::New) => report.received += 1,
                        Ok(Inserted::Duplicate) => report.duplicates += 1,
                        Ok(Inserted::Fork) => report.forks += 1,
                        Err(_) => report.rejected += 1,
                    }
                }
            }
            Message::Done => return Ok(()),
            Message::Hello { .. } | Message::Heads(_) => {
                return Err(SyncError::Protocol("unexpected message during transfer"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{Receiver, Sender, channel};
    use web4_core::crypto::{DeviceKeypair, HybridKeypair};
    use web4_core::event::{Event, SignedEvent};
    use web4_core::identity::{DEFAULT_CERT_VALIDITY, DeviceCert, Inception};
    use web4_core::keylog::{KeyLog, Rotation};
    use web4_core::kind;
    use web4_core::revocation::Revocation;

    const T0: u64 = 1_800_000_000;

    /// In-memory duplex channel; an optional hook can tamper with outgoing messages.
    struct Mem {
        tx: Sender<Message>,
        rx: Receiver<Message>,
        hook: Option<Box<dyn FnMut(Message) -> Message + Send>>,
    }

    impl Channel for Mem {
        fn send(&mut self, m: &Message) -> io::Result<()> {
            let m = match &mut self.hook {
                Some(h) => h(m.clone()),
                None => m.clone(),
            };
            self.tx.send(m).map_err(|_| io::ErrorKind::BrokenPipe.into())
        }
        fn recv(&mut self) -> io::Result<Message> {
            self.rx.recv().map_err(|_| io::ErrorKind::UnexpectedEof.into())
        }
    }

    fn pair() -> (Mem, Mem) {
        let (a_tx, b_rx) = channel();
        let (b_tx, a_rx) = channel();
        (Mem { tx: a_tx, rx: a_rx, hook: None }, Mem { tx: b_tx, rx: b_rx, hook: None })
    }

    struct Node {
        id: IdentityId,
        store: Store,
        cert: DeviceCert,
        dev: DeviceKeypair,
        head: Option<(u64, Hash)>,
        keys: [u8; 64],
        next: [u8; 64],
    }

    impl Node {
        fn new() -> Self {
            let keys = HybridKeypair::generate().unwrap();
            let next = HybridKeypair::generate().unwrap();
            let inc = Inception::create(&keys, next.public()).unwrap();
            let log = KeyLog::new(inc.clone());
            let dev = DeviceKeypair::generate().unwrap();
            let cert = DeviceCert::issue(&keys, &log, dev.public(), "d", T0, DEFAULT_CERT_VALIDITY)
                .unwrap();
            let store = Store::open_in_memory().unwrap();
            store.insert_inception(&inc.encode()).unwrap();
            store.insert_cert(&cert.encode()).unwrap();
            let (keys, next) = (*keys.secret_bytes(), *next.secret_bytes());
            Node { id: inc.id(), store, cert, dev, head: None, keys, next }
        }

        /// A second node holding the same identity and device key (e.g. a cloned
        /// device), with its own empty store. Used to create forks.
        fn twin(&self) -> Node {
            let store = Store::open_in_memory().unwrap();
            store.insert_inception(&self.store.inception_wire(&self.id).unwrap().unwrap()).unwrap();
            store.insert_cert(&self.cert.encode()).unwrap();
            let dev = DeviceKeypair::from_secret_bytes(&self.dev.secret_bytes());
            let cert = self.cert.clone();
            Node { id: self.id, store, cert, dev, head: None, keys: self.keys, next: self.next }
        }

        fn log(&self) -> KeyLog {
            self.store.key_log(&self.id).unwrap().unwrap()
        }

        /// Rotate the identity keys to the committed next ones.
        fn rotate(&mut self) {
            let new = HybridKeypair::from_secret_bytes(&self.next);
            let next = HybridKeypair::generate().unwrap();
            let r = Rotation::create(&self.log(), &new, next.public()).unwrap();
            self.store.insert_rotation(&r.encode()).unwrap();
            (self.keys, self.next) = (self.next, *next.secret_bytes());
        }

        /// Renew the device certificate under the current identity keys.
        fn renew(&mut self, from: u64) {
            let keys = HybridKeypair::from_secret_bytes(&self.keys);
            let dev = self.dev.public();
            self.cert = DeviceCert::issue(&keys, &self.log(), dev, "d", from, 1000).unwrap();
            self.store.insert_cert(&self.cert.encode()).unwrap();
        }

        fn post(&mut self, text: &str) -> SignedEvent {
            self.post_at(text, T0 + 100)
        }

        fn post_at(&mut self, text: &str, base: u64) -> SignedEvent {
            let seq = self.head.map_or(0, |(s, _)| s + 1);
            let ev = Event {
                author: self.id,
                device: *self.dev.public().as_bytes(),
                seq,
                prev: self.head.map(|(_, id)| id),
                created_at: base + seq,
                kind: kind::TEXT_NOTE,
                tags: vec![],
                content: text.as_bytes().to_vec(),
            }
            .sign(&self.dev)
            .unwrap();
            self.store.insert_event(ev.wire()).unwrap();
            self.head = Some((seq, *ev.id()));
            ev
        }
    }

    /// Run a full sync between two nodes, each on its own thread.
    fn sync(
        a: Node,
        b: Node,
        hook: Option<Box<dyn FnMut(Message) -> Message + Send>>,
    ) -> (Node, Node, SyncReport, SyncReport) {
        let (mut ca, mut cb) = pair();
        cb.hook = hook;
        let t = std::thread::spawn(move || {
            let r = respond(&b.store, &b.id, &mut cb).unwrap();
            (b, r)
        });
        let ra = initiate(&a.store, &a.id, &mut ca).unwrap();
        let (b, rb) = t.join().unwrap();
        (a, b, ra, rb)
    }

    fn snapshot(s: &Store) -> Vec<Vec<u8>> {
        let mut all: Vec<Vec<u8>> = s
            .heads()
            .unwrap()
            .into_iter()
            .map(|(d, _, _)| d)
            .collect::<BTreeSet<_>>()
            .iter()
            .flat_map(|d| s.events_after(d, None).unwrap())
            .collect();
        all.sort();
        all
    }

    #[test]
    fn nodes_end_up_identical_and_second_sync_is_empty() {
        let mut a = Node::new();
        let mut b = Node::new();
        for i in 0..5 {
            a.post(&format!("a{i}"));
        }
        for i in 0..3 {
            b.post(&format!("b{i}"));
        }
        let (a, b, ra, rb) = sync(a, b, None);
        assert_eq!((ra.received, ra.sent, ra.rejected), (3, 5, 0));
        assert_eq!((rb.received, rb.sent, rb.rejected), (5, 3, 0));
        assert_eq!(ra.peer, Some(b.id));
        assert_eq!(rb.peer, Some(a.id));
        assert_eq!(snapshot(&a.store), snapshot(&b.store));
        assert_eq!(snapshot(&a.store).len(), 8);
        assert_eq!(a.store.feed(100).unwrap().len(), 8);
        assert!(b.store.feed(100).unwrap().iter().all(|f| f.verified.is_ok()));

        // Second sync transfers nothing.
        let (a, b, ra, rb) = sync(a, b, None);
        assert_eq!(ra, SyncReport { peer: Some(b.id), ..SyncReport::default() });
        assert_eq!(rb, SyncReport { peer: Some(a.id), ..SyncReport::default() });

        // Only new events move after that.
        let mut a = a;
        a.post("late");
        let (_, b, _, rb) = sync(a, b, None);
        assert_eq!(rb.received, 1);
        assert_eq!(b.store.feed(100).unwrap().len(), 9);
    }

    #[test]
    fn relays_third_party_chains() {
        // A syncs with B, then B with C: C receives A's posts via B (store-and-forward).
        let mut a = Node::new();
        let b = Node::new();
        let c = Node::new();
        a.post("from A");
        let (_, b, _, _) = sync(a, b, None);
        let (b, c, _, rc) = sync(b, c, None);
        assert_eq!(rc.received, 1);
        assert_eq!(snapshot(&b.store), snapshot(&c.store));
    }

    #[test]
    fn tampered_event_rejected_valid_ones_still_sync() {
        // B is malicious: it sends one chain intact and alters the last event of another.
        let a = Node::new();
        let mut b = Node::new();
        let mut c = Node::new(); // a second identity whose chain B holds
        b.post("b0");
        b.post("b1");
        c.post("x0");
        let target = c.post("x1");
        // Give B a copy of C's records and events.
        let (_, b, _, _) = sync(c, b, None);
        let target_id = *target.id();
        let hook = Box::new(move |m: Message| match m {
            Message::Events(evs) => Message::Events(
                evs.into_iter()
                    .map(|mut w| {
                        if SignedEvent::decode(&w).is_ok_and(|e| *e.id() == target_id) {
                            // Wire ends: content "x1" (3 bytes), then signature (2 + 64).
                            let n = w.len();
                            assert_eq!(w[n - 67], b'1');
                            w[n - 67] = b'2'; // "x1" -> "x2"
                        }
                        w
                    })
                    .collect(),
            ),
            other => other,
        });
        let (a, _, ra, _) = sync(a, b, Some(hook));
        assert_eq!(ra.rejected, 1);
        assert_eq!(ra.received, 3); // b0, b1, x0
        let texts: BTreeSet<String> =
            a.store.feed(100).unwrap().into_iter().map(|f| f.text).collect();
        assert_eq!(texts, ["b0", "b1", "x0"].into_iter().map(String::from).collect());
        assert!(!a.store.has_event(&target_id).unwrap());
    }

    #[test]
    fn fork_at_equal_seq_is_exchanged_and_kept() {
        let mut a = Node::new();
        let mut b = a.twin();
        a.post("one");
        b.post("two"); // same device key, same seq 0, different event
        let (a, b, ra, rb) = sync(a, b, None);
        assert_eq!((ra.forks, rb.forks), (1, 1));
        assert_eq!(snapshot(&a.store), snapshot(&b.store));
        assert_eq!(snapshot(&a.store).len(), 2);
        let key = *a.dev.public().as_bytes();
        assert_eq!(a.store.forked_devices().unwrap(), vec![key]);
        assert_eq!(b.store.forked_devices().unwrap(), vec![key]);
        assert!(a.store.feed(10).unwrap().is_empty(), "neither fork is authoritative");

        // Syncing again transfers nothing: both heads are now known to both sides.
        let (_, _, ra, rb) = sync(a, b, None);
        assert_eq!((ra.sent, rb.sent), (0, 0));
    }

    #[test]
    fn fork_after_common_prefix_is_exchanged() {
        let mut a = Node::new();
        let mut b = a.twin();
        let e0 = a.post("shared");
        b.store.insert_event(e0.wire()).unwrap();
        b.head = Some((0, *e0.id()));
        a.post("a1");
        b.post("b1"); // both at seq 1, different events
        let (a, b, ra, rb) = sync(a, b, None);
        assert_eq!((ra.sent, rb.sent), (1, 1), "only the differing head events move");
        assert_eq!((ra.forks, rb.forks), (1, 1));
        assert_eq!(snapshot(&a.store), snapshot(&b.store));
        // The shared post is still shown; the forked position is not.
        let texts: Vec<String> = a.store.feed(10).unwrap().into_iter().map(|f| f.text).collect();
        assert_eq!(texts, ["shared"]);
    }

    #[test]
    fn rotations_travel_before_the_certificates_that_need_them() {
        let mut a = Node::new();
        let b = Node::new();
        let c = Node::new();
        a.post("under the first keys");
        for _ in 0..3 {
            a.rotate();
        }
        let late = T0 + DEFAULT_CERT_VALIDITY;
        a.renew(late);
        a.post_at("under the rotated keys", late);
        let (a, b, _, rb) = sync(a, b, None);
        assert_eq!((rb.received, rb.rejected), (2, 0));
        assert_eq!(b.store.key_log(&a.id).unwrap().unwrap().events().count(), 4);
        assert!(b.store.feed(10).unwrap().iter().all(|f| f.verified.is_ok()));
        // And on to a third node that has never met A.
        let (_, c, _, rc) = sync(b, c, None);
        assert_eq!((rc.received, rc.rejected), (2, 0));
        assert_eq!(c.store.key_log(&a.id).unwrap().unwrap().events().count(), 4);
    }

    #[test]
    fn rotation_syncs_without_new_events() {
        let mut a = Node::new();
        a.post("hi");
        let (mut a, b, _, _) = sync(a, Node::new(), None);
        a.rotate();
        let (mut a, b, ra, rb) = sync(a, b, None);
        assert_eq!((ra.sent, rb.received, rb.rejected), (0, 0, 0));
        assert_eq!(b.store.key_log(&a.id).unwrap().unwrap().current().unwrap().seq, 1);
        // Also in the other direction, and for an identity without any events.
        a.rotate();
        let (b, a, _, _) = sync(b, a, None);
        assert_eq!(b.store.key_log(&a.id).unwrap().unwrap().current().unwrap().seq, 2);
        let mut quiet = Node::new();
        quiet.rotate();
        let (b, quiet, rb, _) = sync(b, quiet, None);
        assert_eq!(rb.rejected, 0);
        assert!(b.store.key_log(&quiet.id).unwrap().is_some());
    }

    #[test]
    fn revocation_spreads_and_blocks_later_posts() {
        // `phone` holds the identity's device; `home` holds its identity keys.
        let mut phone = Node::new();
        phone.post("before"); // T0 + 100
        let home = phone.twin();
        let (phone, home, _, _) = sync(phone, home, None);
        let (phone, friend, _, _) = sync(phone, Node::new(), None);

        let keys = HybridKeypair::from_secret_bytes(&home.keys);
        let dev = home.dev.public();
        let rev = Revocation::create(&keys, &home.log(), dev, T0 + 101, "lost").unwrap();
        home.store.insert_revocation(&rev.encode()).unwrap();
        let mut phone = phone;
        phone.post("after"); // T0 + 101: the phone has not heard yet
        assert_eq!(phone.store.feed(10).unwrap().len(), 2);

        // The phone offers its new post; home refuses it and passes the revocation on.
        let (home, phone, rh, _) = sync(home, phone, None);
        assert_eq!((rh.received, rh.rejected), (0, 1));
        let texts = |n: &Node| -> Vec<String> {
            n.store.feed(10).unwrap().into_iter().map(|f| f.text).collect()
        };
        assert_eq!(texts(&home), ["before"]);
        assert_eq!(texts(&phone), ["before"]);
        // It reaches a friend with no new events, and nothing is offered again.
        let (home, friend, _, rf) = sync(home, friend, None);
        assert_eq!((rf.received, rf.rejected), (0, 0));
        let (phone, friend, rp, rf) = sync(phone, friend, None);
        assert_eq!((rp.sent, rp.rejected, rf.rejected), (0, 0, 0));
        assert_eq!(texts(&friend), ["before"]);
        // A node that starts from nothing gets the old post but not the new one.
        for n in [home, phone] {
            let (_, newcomer, _, r) = sync(n, Node::new(), None);
            assert_eq!((r.received, r.rejected), (1, 0));
            assert_eq!(texts(&newcomer), ["before"]);
        }
    }

    #[test]
    fn renewed_certificate_reaches_a_device_of_the_same_identity() {
        let mut primary = Node::new();
        let phone = primary.twin();
        primary.renew(T0 + DEFAULT_CERT_VALIDITY);
        let wire = primary.cert.encode();
        let (_, phone, _, r) = sync(primary, phone, None);
        assert_eq!((r.received, r.rejected), (0, 0));
        assert!(phone.store.newest_cert_wires(&phone.id).unwrap().contains(&wire));
    }

    #[test]
    fn key_log_fork_spreads_and_flags_the_identity() {
        // Two holders of the same next keys rotate differently.
        let mut a = Node::new();
        a.post("before");
        let mut thief = a.twin();
        a.rotate();
        thief.rotate();
        let id = a.id;
        let (a, thief, ra, rt) = sync(a, thief, None);
        assert_eq!((ra.rejected, rt.rejected), (0, 0));
        let (a, c, _, _) = sync(a, Node::new(), None);
        for n in [&a, &thief, &c] {
            assert!(n.store.key_log(&id).unwrap().unwrap().compromised());
            assert!(n.store.feed(10).unwrap()[0].verified.is_ok(), "older posts stay good");
        }
    }

    #[test]
    fn protocol_violations_stop_the_sync() {
        let a = Node::new();
        let (mut ca, mut cb) = pair();
        cb.send(&Message::Done).unwrap(); // instead of Hello
        assert!(matches!(initiate(&a.store, &a.id, &mut ca), Err(SyncError::Protocol(_))));

        let (mut ca, mut cb) = pair();
        cb.send(&Message::Hello { version: 99, identity: a.id }).unwrap();
        assert!(matches!(initiate(&a.store, &a.id, &mut ca), Err(SyncError::Protocol(_))));
    }

    #[test]
    fn large_sync_is_split_into_frames() {
        let mut a = Node::new();
        let b = Node::new();
        let big = "x".repeat(60_000);
        for _ in 0..40 {
            a.post(&big); // ~2.4 MB in total: needs several 1 MiB frames
        }
        let (a, b, ra, rb) = sync(a, b, None);
        assert_eq!((ra.sent, rb.received), (40, 40));
        assert_eq!(snapshot(&a.store), snapshot(&b.store));
    }
}
