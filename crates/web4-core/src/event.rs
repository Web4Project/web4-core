//! Events (spec 4).
//!
//! An event is a CBOR array of fields 0–8 (see [`Event`]). Its **id** is BLAKE3 of
//! that encoding. The device signs `"web4-event-v1" || id` with Ed25519. The
//! **wire form** is the same array with the 64-byte signature appended (10 items).
//!
//! Validity (spec 4.2) is checked in layers so callers can do the cheap parts first:
//! 1. [`SignedEvent::decode`] — exact format, canonical encoding, 64 KiB limit.
//! 2. [`SignedEvent::verify_signature`] — the signature matches the `device` key.
//! 3. [`SignedEvent::verify`] — plus a certificate from the author for that device
//!    key whose window contains `created_at` (spec 4.2 rule 3).
//! 4. [`check_link`] / [`is_fork`] — `seq`/`prev` chain rules and fork detection.
//!
//! Events do not name a certificate. Chains belong to the device key, so renewing
//! a certificate keeps the same chain.

use crate::cbor::{self, Value};
use crate::identity::{DeviceCert, IdentityId};
use crate::keylog::KeyLog;
use crate::{Error, kind};
use web4_crypto::{DeviceKeypair, DevicePublicKey, DeviceSignature, Hash, hash};

/// Signature domain for events.
pub const DOMAIN_EVENT: &str = "web4-event-v1";
/// Largest accepted wire form (spec 4.2 rule 5).
pub const MAX_EVENT_SIZE: usize = 64 * 1024;
/// Event format version.
pub const VERSION: u64 = 1;

/// The unsigned fields of an event, in wire order.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Event {
    /// 1: identity ID of the author.
    pub author: IdentityId,
    /// 2: the device's Ed25519 public key. Device chains belong to this key.
    pub device: [u8; 32],
    /// 3: position in this device's chain, from 0.
    pub seq: u64,
    /// 4: id of this device's previous event; `None` only when `seq == 0`.
    pub prev: Option<Hash>,
    /// 5: author's claimed Unix time in seconds (not trusted).
    pub created_at: u64,
    /// 6: event kind (see [`crate::kind`]).
    pub kind: u64,
    /// 7: tags, e.g. `[["reply", "<event id>"]]`.
    pub tags: Vec<Vec<String>>,
    /// 8: payload.
    pub content: Vec<u8>,
}

impl Event {
    fn encode_into(&self, out: &mut Vec<u8>, items: usize) {
        cbor::array(out, items);
        cbor::uint(out, VERSION);
        cbor::bytes(out, &self.author.0);
        cbor::bytes(out, &self.device);
        cbor::uint(out, self.seq);
        match &self.prev {
            Some(p) => cbor::bytes(out, p),
            None => cbor::null(out),
        }
        cbor::uint(out, self.created_at);
        cbor::uint(out, self.kind);
        cbor::array(out, self.tags.len());
        for tag in &self.tags {
            cbor::array(out, tag.len());
            for t in tag {
                cbor::text(out, t);
            }
        }
        cbor::bytes(out, &self.content);
    }

    /// Canonical encoding of fields 0–8.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.content.len());
        self.encode_into(&mut out, 9);
        out
    }

    /// Event id: BLAKE3 of [`Self::encode`].
    #[must_use]
    pub fn id(&self) -> Hash {
        hash(&self.encode())
    }

    /// Sign with the device key, producing the wire form.
    pub fn sign(self, device: &DeviceKeypair) -> Result<SignedEvent, Error> {
        if (self.seq == 0) != self.prev.is_none() {
            return Err(Error::Invalid("prev must be null exactly when seq is 0"));
        }
        let mut wire = Vec::with_capacity(200 + self.content.len());
        self.encode_into(&mut wire, 10);
        let id = hash(&body_of(&wire));
        let signature = device.sign(DOMAIN_EVENT, &id)?;
        cbor::bytes(&mut wire, &signature.0);
        if wire.len() > MAX_EVENT_SIZE {
            return Err(Error::Invalid("event larger than 64 KiB"));
        }
        Ok(SignedEvent { event: self, id, signature, wire })
    }
}

/// Turn a 10-item wire buffer that does not yet hold the signature into the
/// 9-item body by swapping the array header (0x8a → 0x89).
fn body_of(unsigned_wire: &[u8]) -> Vec<u8> {
    let mut b = unsigned_wire.to_vec();
    b[0] = 0x89;
    b
}

/// A signed event, with its id and wire bytes kept for storage and relaying.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SignedEvent {
    event: Event,
    id: Hash,
    signature: DeviceSignature,
    wire: Vec<u8>,
}

impl SignedEvent {
    /// The unsigned fields.
    #[must_use]
    pub fn event(&self) -> &Event {
        &self.event
    }

    /// Event id.
    #[must_use]
    pub fn id(&self) -> &Hash {
        &self.id
    }

    /// Wire form (10-item CBOR array).
    #[must_use]
    pub fn wire(&self) -> &[u8] {
        &self.wire
    }

    /// Parse the wire form. Checks format, canonical encoding and size, but **not**
    /// the signature: call [`Self::verify`] for that.
    pub fn decode(wire: &[u8]) -> Result<Self, Error> {
        if wire.len() > MAX_EVENT_SIZE {
            return Err(Error::Invalid("event larger than 64 KiB"));
        }
        let v = cbor::decode(wire)?;
        let f = v.array_of(10)?;
        if f[0].as_uint()? != VERSION {
            return Err(Error::Invalid("unknown event version"));
        }
        let mut tags = Vec::new();
        for tag in f[7].as_array()? {
            tags.push(
                tag.as_array()?
                    .iter()
                    .map(|t| t.as_text().map(str::to_owned))
                    .collect::<Result<Vec<_>, _>>()?,
            );
        }
        let event = Event {
            author: IdentityId(f[1].as_fixed()?),
            device: f[2].as_fixed()?,
            seq: f[3].as_uint()?,
            prev: f[4].as_opt_hash()?,
            created_at: f[5].as_uint()?,
            kind: f[6].as_uint()?,
            tags,
            content: f[8].as_bytes()?.to_vec(),
        };
        if (event.seq == 0) != event.prev.is_none() {
            return Err(Error::Invalid("prev must be null exactly when seq is 0"));
        }
        if matches!(f[4], Value::Null) != event.prev.is_none() {
            return Err(Error::Invalid("bad prev field"));
        }
        let signature = DeviceSignature::from_bytes(f[9].as_bytes()?)?;
        // The strict decoder already guarantees canonical form; this is a cheap
        // belt-and-braces check of spec 4.2 rule 1.
        let body = event.encode();
        let sig_start = wire.len() - (2 + 64);
        if body[1..] != wire[1..sig_start] {
            return Err(Error::Encoding(cbor::Error::NonCanonical));
        }
        Ok(Self { id: hash(&body), event, signature, wire: wire.to_vec() })
    }

    /// Spec 4.2 rule 2: the signature verifies against the `device` key.
    /// Cheap; needs no certificate.
    pub fn verify_signature(&self) -> Result<(), Error> {
        let key = DevicePublicKey::from_bytes(&self.event.device)?;
        Ok(key.verify(DOMAIN_EVENT, &self.id, &self.signature)?)
    }

    /// Spec 4.2 rules 2–3 against one candidate certificate and the author's
    /// key event log:
    /// - the device signature is valid,
    /// - the certificate is for this device key and from `author`,
    /// - the certificate is validly signed by the author's keys,
    /// - `created_at` lies inside the certificate's window. Whether the
    ///   certificate is valid *now* does not matter, so old posts keep syncing.
    pub fn verify(&self, cert: &DeviceCert, log: &KeyLog) -> Result<(), Error> {
        if log.id() != self.event.author {
            return Err(Error::Invalid("identity does not match author"));
        }
        self.verify_signature()?;
        self.check_cert(cert)?;
        cert.verify(log)
    }

    /// The certificate-dependent part of [`Self::verify`], **without** checking the
    /// certificate's own signature (callers that already verified the certificate,
    /// such as the store, use this to avoid repeating the costly ML-DSA check).
    pub fn check_cert(&self, cert: &DeviceCert) -> Result<(), Error> {
        let e = &self.event;
        if e.kind == kind::KEY_EVENT || e.kind == kind::DEVICE_CERT {
            return Err(Error::Invalid("key events and certificates are records, not events"));
        }
        if cert.device.as_bytes() != &e.device {
            return Err(Error::Invalid("certificate is for a different device key"));
        }
        if cert.identity != e.author {
            return Err(Error::Invalid("certificate does not belong to the author"));
        }
        cert.check_time(e.created_at)
    }
}

/// Check that `next` correctly follows `prev` in a device chain (spec 4.2 rule 4).
/// Pass `None` for `prev` when `next` should be the first event (`seq` 0).
pub fn check_link(prev: Option<&SignedEvent>, next: &SignedEvent) -> Result<(), Error> {
    let n = next.event();
    match prev {
        None if n.seq == 0 && n.prev.is_none() => Ok(()),
        None => Err(Error::Invalid("chain does not start at seq 0")),
        Some(p) => {
            let pe = p.event();
            if pe.device != n.device || pe.author != n.author {
                return Err(Error::Invalid("events are from different devices"));
            }
            if pe.seq.checked_add(1) != Some(n.seq) {
                return Err(Error::Invalid("gap or repeat in seq"));
            }
            if n.prev != Some(*p.id()) {
                return Err(Error::Invalid("prev does not match previous event"));
            }
            Ok(())
        }
    }
}

/// Two different events with the same device and `seq` are a fork (spec 4.2 rule 4).
#[must_use]
pub fn is_fork(a: &SignedEvent, b: &SignedEvent) -> bool {
    a.event.device == b.event.device && a.event.seq == b.event.seq && a.id != b.id
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{DEFAULT_CERT_VALIDITY, Inception};
    use crate::keylog::Rotation;
    use crate::renew::RenewRequest;
    use crate::revocation::Revocation;
    use web4_crypto::HybridKeypair;

    const T0: u64 = 1_800_000_000;

    struct Fixture {
        inc: Inception,
        log: KeyLog,
        cert: DeviceCert,
        dev: DeviceKeypair,
    }

    fn fixture_from(
        id_secret: &[u8; 64],
        next_secret: &[u8; 64],
        dev_secret: &[u8; 32],
    ) -> Fixture {
        // Deterministic ML-DSA so the test vectors are reproducible.
        let keys = HybridKeypair::from_secret_bytes(id_secret).deterministic_for_test_vectors();
        let next = HybridKeypair::from_secret_bytes(next_secret);
        let inc = Inception::create(&keys, next.public()).unwrap();
        let log = KeyLog::new(inc.clone());
        let dev = DeviceKeypair::from_secret_bytes(dev_secret);
        let cert =
            DeviceCert::issue(&keys, &log, dev.public(), "test device", T0, DEFAULT_CERT_VALIDITY)
                .unwrap();
        Fixture { inc, log, cert, dev }
    }

    fn fixture() -> Fixture {
        let mut a = [0u8; 64];
        let mut b = [0u8; 64];
        let mut c = [0u8; 32];
        web4_crypto::random_bytes(&mut a).unwrap();
        web4_crypto::random_bytes(&mut b).unwrap();
        web4_crypto::random_bytes(&mut c).unwrap();
        fixture_from(&a, &b, &c)
    }

    fn note(f: &Fixture, seq: u64, prev: Option<Hash>, text: &str) -> SignedEvent {
        Event {
            author: f.inc.id(),
            device: *f.dev.public().as_bytes(),
            seq,
            prev,
            created_at: T0 + 60 + seq,
            kind: kind::TEXT_NOTE,
            tags: vec![],
            content: text.as_bytes().to_vec(),
        }
        .sign(&f.dev)
        .unwrap()
    }

    #[test]
    fn round_trip_is_byte_identical() {
        let f = fixture();
        let mut ev = note(&f, 0, None, "hello").event().clone();
        ev.tags = vec![vec!["reply".into(), "abc".into()], vec![]];
        let s = ev.sign(&f.dev).unwrap();
        let back = SignedEvent::decode(s.wire()).unwrap();
        assert_eq!(back, s);
        assert_eq!(back.wire(), s.wire());
        assert_eq!(back.id(), &back.event().id());
        back.verify(&f.cert, &f.log).unwrap();
    }

    #[test]
    fn rejects_bad_signature() {
        let f = fixture();
        let s = note(&f, 0, None, "hello");
        // Tamper with the content: the id changes, so the signature no longer matches.
        let mut wire = s.wire().to_vec();
        let pos = wire.windows(5).position(|w| w == b"hello").unwrap();
        wire[pos] = b'j';
        let t = SignedEvent::decode(&wire).unwrap();
        assert!(matches!(t.verify(&f.cert, &f.log), Err(Error::Crypto(_))));
        // Tamper with the signature itself.
        let mut wire = s.wire().to_vec();
        *wire.last_mut().unwrap() ^= 1;
        assert!(SignedEvent::decode(&wire).unwrap().verify(&f.cert, &f.log).is_err());
        // A different device's signature.
        let other = fixture();
        let forged = s.event().clone().sign(&other.dev).unwrap();
        assert!(forged.verify(&f.cert, &f.log).is_err());
    }

    #[test]
    fn rejects_wrong_certificate_or_author() {
        let f = fixture();
        let g = fixture();
        let s = note(&f, 0, None, "x");
        assert!(s.verify(&g.cert, &f.log).is_err());
        assert!(s.verify(&f.cert, &g.log).is_err());
    }

    #[test]
    fn rejects_event_outside_certificate_window() {
        let f = fixture();
        for t in [T0 - 1, T0 + DEFAULT_CERT_VALIDITY] {
            let mut e = note(&f, 0, None, "x").event().clone();
            e.created_at = t;
            assert!(e.sign(&f.dev).unwrap().verify(&f.cert, &f.log).is_err(), "t={t}");
        }
    }

    #[test]
    fn old_event_verifies_after_certificate_expired() {
        // The certificate window [T0, T0+14d) is long past in real time (T0 is in
        // 2027 here, but nothing consults the clock): only created_at matters.
        let past: u64 = 1_000_000_000; // 2001
        let keys = HybridKeypair::generate().unwrap();
        let next = HybridKeypair::generate().unwrap();
        let inc = Inception::create(&keys, next.public()).unwrap();
        let log = KeyLog::new(inc.clone());
        let dev = DeviceKeypair::generate().unwrap();
        let cert = DeviceCert::issue(&keys, &log, dev.public(), "old", past, 100).unwrap();
        let mut e = Event {
            author: inc.id(),
            device: *dev.public().as_bytes(),
            seq: 0,
            prev: None,
            created_at: past + 50,
            kind: kind::TEXT_NOTE,
            tags: vec![],
            content: b"from 2001".to_vec(),
        };
        e.clone().sign(&dev).unwrap().verify(&cert, &log).unwrap();
        e.created_at = past + 100; // just outside the window
        assert!(e.sign(&dev).unwrap().verify(&cert, &log).is_err());
    }

    #[test]
    fn rejects_wrong_prev_and_seq_gaps() {
        let f = fixture();
        let e0 = note(&f, 0, None, "a");
        let e1 = note(&f, 1, Some(*e0.id()), "b");
        let e2 = note(&f, 2, Some(*e1.id()), "c");
        check_link(None, &e0).unwrap();
        check_link(Some(&e0), &e1).unwrap();
        check_link(Some(&e1), &e2).unwrap();

        assert!(check_link(None, &e1).is_err()); // chain must start at 0
        assert!(check_link(Some(&e0), &e2).is_err()); // gap
        assert!(check_link(Some(&e1), &e1).is_err()); // repeat
        let wrong_prev = note(&f, 1, Some([7; 32]), "b");
        assert!(check_link(Some(&e0), &wrong_prev).is_err());
        // seq 0 with a prev, or seq > 0 without one, cannot even be signed.
        let mut bad = e0.event().clone();
        bad.prev = Some([1; 32]);
        assert!(bad.sign(&f.dev).is_err());
    }

    #[test]
    fn detects_fork() {
        let f = fixture();
        let a = note(&f, 0, None, "one");
        let b = note(&f, 0, None, "two");
        assert!(is_fork(&a, &b));
        assert!(!is_fork(&a, &a));
    }

    #[test]
    fn rejects_oversized_event() {
        let f = fixture();
        let mut e = note(&f, 0, None, "").event().clone();
        e.content = vec![0; MAX_EVENT_SIZE];
        assert!(e.clone().sign(&f.dev).is_err());
        // Just under the limit is fine.
        let overhead = note(&f, 0, None, "").wire().len();
        e.content = vec![0; MAX_EVENT_SIZE - overhead - 2];
        let ok = e.sign(&f.dev).unwrap();
        assert!(ok.wire().len() <= MAX_EVENT_SIZE);
        let mut big = ok.wire().to_vec();
        big.resize(MAX_EVENT_SIZE + 1, 0);
        assert!(SignedEvent::decode(&big).is_err());
    }

    #[test]
    fn rejects_non_canonical_and_malformed() {
        let f = fixture();
        let s = note(&f, 0, None, "x");
        let wire = s.wire();
        // Re-encode `seq` (0x00) in the long form 0x1800.
        let seq_pos = 1 + 1 + 2 + 32 + 2 + 32; // header, version, author, device
        assert_eq!(wire[seq_pos], 0x00);
        let mut long = wire[..seq_pos].to_vec();
        long.extend_from_slice(&[0x18, 0x00]);
        long.extend_from_slice(&wire[seq_pos + 1..]);
        assert!(matches!(SignedEvent::decode(&long), Err(Error::Encoding(_))));
        // Wrong item count, wrong version, trailing byte.
        assert!(SignedEvent::decode(&wire[..wire.len() - 1]).is_err());
        let mut v2 = wire.to_vec();
        v2[1] = 0x02;
        assert!(SignedEvent::decode(&v2).is_err());
        let mut trailing = wire.to_vec();
        trailing.push(0);
        assert!(SignedEvent::decode(&trailing).is_err());
        // Key events / certificates are not valid as events.
        let mut e = s.event().clone();
        e.kind = kind::DEVICE_CERT;
        assert!(e.sign(&f.dev).unwrap().verify(&f.cert, &f.log).is_err());
    }

    // -----------------------------------------------------------------------
    // Test vectors
    // -----------------------------------------------------------------------

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn vector_json() -> String {
        let id_secret: [u8; 64] = std::array::from_fn(|i| i as u8);
        let next_secret: [u8; 64] = std::array::from_fn(|i| 0x40 + i as u8);
        let dev_secret: [u8; 32] = std::array::from_fn(|i| 0x80 + i as u8);
        let f = fixture_from(&id_secret, &next_secret, &dev_secret);
        let e0 = Event {
            author: f.inc.id(),
            device: *f.dev.public().as_bytes(),
            seq: 0,
            prev: None,
            created_at: T0 + 60,
            kind: kind::TEXT_NOTE,
            tags: vec![],
            content: b"hello from A".to_vec(),
        }
        .sign(&f.dev)
        .unwrap();
        let e1 = Event {
            author: f.inc.id(),
            device: *f.dev.public().as_bytes(),
            seq: 1,
            prev: Some(*e0.id()),
            created_at: T0 + 120,
            kind: kind::TEXT_NOTE,
            tags: vec![vec!["reply".into(), hex(e0.id())]],
            content: "second post — ünïcödé".as_bytes().to_vec(),
        }
        .sign(&f.dev)
        .unwrap();

        // Rotation to the committed next keys, which commit to a third pair.
        let after_secret: [u8; 64] = std::array::from_fn(|i| 0xc0 ^ i as u8);
        let next = HybridKeypair::from_secret_bytes(&next_secret).deterministic_for_test_vectors();
        let after = HybridKeypair::from_secret_bytes(&after_secret);
        let rot = Rotation::create(&f.log, &next, after.public(), T0 + 7200).unwrap();

        // Revocation of the device, signed by the inception's keys.
        let keys = HybridKeypair::from_secret_bytes(&id_secret).deterministic_for_test_vectors();
        let rev = Revocation::create(&keys, &f.log, T0 + 3700, f.dev.public(), T0 + 3600, "lost")
            .unwrap();

        // The device asks for a new certificate during a sync.
        let renew = RenewRequest::create(&f.inc.id(), &f.dev, T0 + 86_400).unwrap();

        let ev = |s: &SignedEvent| {
            let e = s.event();
            let tags = e
                .tags
                .iter()
                .map(|t| {
                    format!(
                        "[{}]",
                        t.iter().map(|x| format!("\"{x}\"")).collect::<Vec<_>>().join(", ")
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                concat!(
                    "    {{\n",
                    "      \"fields\": {{\n",
                    "        \"version\": 1,\n",
                    "        \"author\": \"{}\",\n",
                    "        \"device\": \"{}\",\n",
                    "        \"seq\": {},\n",
                    "        \"prev\": {},\n",
                    "        \"created_at\": {},\n",
                    "        \"kind\": {},\n",
                    "        \"tags\": [{}],\n",
                    "        \"content_hex\": \"{}\"\n",
                    "      }},\n",
                    "      \"expected_body_hex\": \"{}\",\n",
                    "      \"expected_id\": \"{}\",\n",
                    "      \"expected_wire_hex\": \"{}\"\n",
                    "    }}"
                ),
                hex(&e.author.0),
                hex(&e.device),
                e.seq,
                e.prev.map_or("null".to_owned(), |p| format!("\"{}\"", hex(&p))),
                e.created_at,
                e.kind,
                tags,
                hex(&e.content),
                hex(&e.encode()),
                hex(s.id()),
                hex(s.wire()),
            )
        };

        format!(
            concat!(
                "{{\n",
                "  \"description\": \"Web4 event format v1 test vectors (spec-v2 sections 2, 3, 4). ",
                "All values are lowercase hex unless noted. Hybrid secret = ML-DSA-65 seed (32) || Ed25519 seed (32). ",
                "ML-DSA-65 signatures here use the FIPS 204 deterministic variant with an empty context so they are reproducible; real keys use hedged signing, which verifies the same way. Event field device is the device Ed25519 public key. ",
                "Signed messages are ASCII domain || 32-byte id.\",\n",
                "  \"identity_secret\": \"{}\",\n",
                "  \"next_identity_secret\": \"{}\",\n",
                "  \"device_secret\": \"{}\",\n",
                "  \"identity_id\": \"{}\",\n",
                "  \"identity_id_bech32m\": \"{}\",\n",
                "  \"inception_wire_hex\": \"{}\",\n",
                "  \"device_cert\": {{\n",
                "    \"fields\": {{\n",
                "      \"version\": 1,\n",
                "      \"kind\": 100,\n",
                "      \"identity\": \"{}\",\n",
                "      \"key_event_id\": \"{}\",\n",
                "      \"device_key\": \"{}\",\n",
                "      \"name\": \"{}\",\n",
                "      \"valid_from\": {},\n",
                "      \"valid_until\": {}\n",
                "    }},\n",
                "    \"expected_id\": \"{}\",\n",
                "    \"expected_wire_hex\": \"{}\"\n",
                "  }},\n",
                "  \"rotation\": {{\n",
                "    \"fields\": {{\n",
                "      \"version\": 1,\n",
                "      \"kind\": 0,\n",
                "      \"op\": 1,\n",
                "      \"identity\": \"{}\",\n",
                "      \"seq\": {},\n",
                "      \"prev\": \"{}\",\n",
                "      \"created_at\": {},\n",
                "      \"current_keys\": \"the hybrid public key of next_identity_secret\",\n",
                "      \"next_keys_hash\": \"{}\"\n",
                "    }},\n",
                "    \"after_next_identity_secret\": \"{}\",\n",
                "    \"expected_id\": \"{}\",\n",
                "    \"expected_wire_hex\": \"{}\"\n",
                "  }},\n",
                "  \"revocation\": {{\n",
                "    \"fields\": {{\n",
                "      \"version\": 1,\n",
                "      \"kind\": 101,\n",
                "      \"identity\": \"{}\",\n",
                "      \"key_event_id\": \"{}\",\n",
                "      \"created_at\": {},\n",
                "      \"device_key\": \"{}\",\n",
                "      \"revoked_from\": {},\n",
                "      \"reason\": \"{}\"\n",
                "    }},\n",
                "    \"expected_id\": \"{}\",\n",
                "    \"expected_wire_hex\": \"{}\"\n",
                "  }},\n",
                "  \"renew_request\": {{\n",
                "    \"fields\": {{\n",
                "      \"identity\": \"{}\",\n",
                "      \"device_key\": \"{}\",\n",
                "      \"time\": {}\n",
                "    }},\n",
                "    \"expected_signature_hex\": \"{}\"\n",
                "  }},\n",
                "  \"events\": [\n{},\n{}\n  ]\n",
                "}}\n"
            ),
            hex(&id_secret),
            hex(&next_secret),
            hex(&dev_secret),
            hex(&f.inc.id().0),
            f.inc.id(),
            hex(&f.inc.encode()),
            hex(&f.cert.identity.0),
            hex(&f.cert.key_event_id),
            hex(f.cert.device.as_bytes()),
            f.cert.name,
            f.cert.valid_from,
            f.cert.valid_until,
            hex(&f.cert.id()),
            hex(&f.cert.encode()),
            hex(&rot.identity().0),
            rot.seq(),
            hex(rot.prev()),
            rot.created_at(),
            hex(&after.public().fingerprint()),
            hex(&after_secret),
            hex(rot.id()),
            hex(&rot.encode()),
            hex(&rev.identity.0),
            hex(&rev.key_event_id),
            rev.created_at,
            hex(rev.device.as_bytes()),
            rev.revoked_from,
            rev.reason,
            hex(&rev.id()),
            hex(&rev.encode()),
            hex(&f.inc.id().0),
            hex(renew.device.as_bytes()),
            renew.time,
            hex(&renew.signature.0),
            ev(&e0),
            ev(&e1),
        )
    }

    /// The checked-in vector file must match what this implementation produces.
    /// Regenerate (only when the format intentionally changes) with:
    /// `WEB4_REGEN_VECTORS=1 cargo test -p web4-core test_vectors`
    #[test]
    fn test_vectors() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/event-v1.json");
        let json = vector_json();
        if std::env::var_os("WEB4_REGEN_VECTORS").is_some() {
            std::fs::write(&path, &json).unwrap();
        }
        let on_disk = std::fs::read_to_string(&path).expect("test-vectors/event-v1.json missing");
        assert_eq!(on_disk, json, "event-v1.json does not match the implementation");
        assert!(json.contains("\"identity_id_bech32m\": \"w4id1"));
    }
}
