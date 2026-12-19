//! Key rotation and an identity's key event log (spec 3.2).
//!
//! ## Rotation record (kind 0, op 1)
//!
//! Wire form, a CBOR array of 10 items:
//!
//! | # | Field | Type |
//! |---|---|---|
//! | 0 | version | uint `1` |
//! | 1 | kind | uint `0` (identity key event record) |
//! | 2 | op | uint `1` = rotate |
//! | 3 | identity | bytes(32): identity ID |
//! | 4 | seq | uint: previous key event's `seq` + 1 |
//! | 5 | prev | bytes(32): previous key event's id |
//! | 6 | created_at | uint, claimed time of the rotation in Unix seconds |
//! | 7 | keys | bytes: the new hybrid public key |
//! | 8 | next | bytes(32): BLAKE3 of the hybrid public key after that |
//! | 9 | signature | bytes: hybrid signature by the **new** `keys` |
//!
//! The **id** is BLAKE3 of the encoding of items 0–8, and the signature covers
//! `"web4-keyevent-v1" || id`.
//!
//! Every key event commits to the hash of the keys that may replace it, so only
//! the holder of those keys can rotate: stealing the *current* keys is not enough.
//!
//! A certificate or revocation signed with keys that have since been replaced counts
//! only if its own time is before the rotation's `created_at`
//! ([`KeyLog::check_not_superseded`]). Certificates last at most
//! [`MAX_CERT_VALIDITY`](crate::identity::MAX_CERT_VALIDITY), so old keys are
//! worthless to a thief that long after a rotation, even with backdating.

use crate::cbor;
use crate::identity::{DOMAIN_KEY_EVENT, IdentityId, Inception};
use crate::{Error, kind};
use web4_crypto::{Hash, HybridKeypair, HybridPublicKey, HybridSignature, hash};

const VERSION: u64 = 1;
const OP_ROTATE: u64 = 1;

/// A rotation: the identity's keys are replaced by the ones committed to before.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Rotation {
    identity: IdentityId,
    seq: u64,
    prev: Hash,
    created_at: u64,
    keys: HybridPublicKey,
    next: Hash,
    signature: HybridSignature,
    id: Hash,
}

impl Rotation {
    /// Rotate `log`'s identity to `new` keys, committing to `next` after that.
    /// What the old keys signed at or after `created_at` (Unix seconds) is void.
    ///
    /// Fails if `new` are not the keys the current key event committed to, or if
    /// the identity is compromised (see [`KeyLog::current`]).
    pub fn create(
        log: &KeyLog,
        new: &HybridKeypair,
        next: &HybridPublicKey,
        created_at: u64,
    ) -> Result<Self, Error> {
        let cur = log.current()?;
        let seq = cur.seq.checked_add(1).ok_or(Error::Invalid("key event seq overflow"))?;
        let rotation = Self::signed(log.id(), seq, *cur.id, created_at, new, next)?;
        rotation.check_follows(&cur)?;
        Ok(rotation)
    }

    /// Build and sign a rotation without checking it against a log.
    fn signed(
        identity: IdentityId,
        seq: u64,
        prev: Hash,
        created_at: u64,
        new: &HybridKeypair,
        next: &HybridPublicKey,
    ) -> Result<Self, Error> {
        let mut me = Self {
            identity,
            seq,
            prev,
            created_at,
            keys: new.public().clone(),
            next: next.fingerprint(),
            signature: HybridSignature::from_bytes(&[0; web4_crypto::HYBRID_SIGNATURE_LEN])?,
            id: [0; 32],
        };
        me.id = hash(&me.body(9));
        me.signature = new.sign(DOMAIN_KEY_EVENT, &me.id)?;
        Ok(me)
    }

    fn body(&self, items: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(5500);
        cbor::array(&mut out, items);
        cbor::uint(&mut out, VERSION);
        cbor::uint(&mut out, kind::KEY_EVENT);
        cbor::uint(&mut out, OP_ROTATE);
        cbor::bytes(&mut out, &self.identity.0);
        cbor::uint(&mut out, self.seq);
        cbor::bytes(&mut out, &self.prev);
        cbor::uint(&mut out, self.created_at);
        cbor::bytes(&mut out, self.keys.as_bytes());
        cbor::bytes(&mut out, &self.next);
        out
    }

    /// Id of this key event.
    #[must_use]
    pub fn id(&self) -> &Hash {
        &self.id
    }

    /// The identity whose keys are rotated.
    #[must_use]
    pub fn identity(&self) -> &IdentityId {
        &self.identity
    }

    /// Position in the key event log (the inception is 0).
    #[must_use]
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// Id of the key event this one follows.
    #[must_use]
    pub fn prev(&self) -> &Hash {
        &self.prev
    }

    /// Claimed time of the rotation (Unix seconds).
    #[must_use]
    pub fn created_at(&self) -> u64 {
        self.created_at
    }

    /// Wire form (10-item CBOR array).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.body(10);
        cbor::bytes(&mut out, self.signature.as_bytes());
        out
    }

    /// Parse the wire form. Checks shape and canonical encoding only; a rotation
    /// means nothing until [`KeyLog::add`] has accepted it.
    pub fn decode(wire: &[u8]) -> Result<Self, Error> {
        let v = cbor::decode(wire)?;
        let f = v.array_of(10)?;
        if f[0].as_uint()? != VERSION
            || f[1].as_uint()? != kind::KEY_EVENT
            || f[2].as_uint()? != OP_ROTATE
        {
            return Err(Error::Invalid("not a rotation record"));
        }
        let mut me = Self {
            identity: IdentityId(f[3].as_fixed()?),
            seq: f[4].as_uint()?,
            prev: f[5].as_fixed()?,
            created_at: f[6].as_uint()?,
            keys: HybridPublicKey::from_bytes(f[7].as_bytes()?)?,
            next: f[8].as_fixed()?,
            signature: HybridSignature::from_bytes(f[9].as_bytes()?)?,
            id: [0; 32],
        };
        if me.encode() != wire {
            return Err(Error::Encoding(cbor::Error::NonCanonical));
        }
        me.id = hash(&me.body(9));
        Ok(me)
    }

    /// Does this rotation validly follow `prev`?
    fn check_follows(&self, prev: &KeyEventRef<'_>) -> Result<(), Error> {
        if self.prev != *prev.id {
            return Err(Error::Invalid("rotation does not follow this key event"));
        }
        if prev.seq.checked_add(1) != Some(self.seq) {
            return Err(Error::Invalid("gap or repeat in key event seq"));
        }
        // Pre-rotation: cheap, and checked before the slow signature.
        if self.keys.fingerprint() != *prev.next {
            return Err(Error::Invalid("rotation keys are not the ones committed to"));
        }
        Ok(self.keys.verify(DOMAIN_KEY_EVENT, &self.id, &self.signature)?)
    }
}

/// One entry of a [`KeyLog`]: the inception or a rotation.
#[derive(Clone, Copy, Debug)]
pub struct KeyEventRef<'a> {
    /// Key event id (for the inception, the identity ID).
    pub id: &'a Hash,
    /// Position in the log.
    pub seq: u64,
    /// The identity's keys from this event on.
    pub keys: &'a HybridPublicKey,
    /// Hash of the keys that may replace them.
    pub next: &'a Hash,
}

/// A verified key event log: the inception and every valid rotation known.
///
/// Normally a straight chain. Two valid key events with the same `seq` mean the
/// next keys leaked; both are kept and the identity counts as **compromised**.
/// Then no key event from the fork onwards is authoritative.
#[derive(Clone, Debug)]
pub struct KeyLog {
    id: IdentityId,
    inception: Inception,
    rotations: Vec<Rotation>,
    /// Lowest `seq` held by more than one key event.
    fork: Option<u64>,
}

impl KeyLog {
    /// A log holding only the (already verified) inception.
    #[must_use]
    pub fn new(inception: Inception) -> Self {
        Self { id: inception.id(), inception, rotations: Vec::new(), fork: None }
    }

    /// Verify `rotation` and add it. The key event it follows must already be in
    /// the log. Adding one twice changes nothing.
    pub fn add(&mut self, rotation: Rotation) -> Result<(), Error> {
        if rotation.identity != self.id {
            return Err(Error::Invalid("rotation belongs to a different identity"));
        }
        if self.get(&rotation.id).is_some() {
            return Ok(());
        }
        let prev = self.get(&rotation.prev).ok_or(Error::Missing("previous key event"))?;
        rotation.check_follows(&prev)?;
        if self.rotations.iter().any(|r| r.seq == rotation.seq) {
            self.fork = Some(self.fork.map_or(rotation.seq, |f| f.min(rotation.seq)));
        }
        self.rotations.push(rotation);
        Ok(())
    }

    /// The identity this log belongs to.
    #[must_use]
    pub fn id(&self) -> IdentityId {
        self.id
    }

    /// Every key event, the inception first. Each comes after the one it follows.
    pub fn events(&self) -> impl Iterator<Item = KeyEventRef<'_>> {
        std::iter::once(KeyEventRef {
            id: &self.id.0,
            seq: 0,
            keys: self.inception.keys(),
            next: self.inception.next_commitment(),
        })
        .chain(self.rotations.iter().map(|r| KeyEventRef {
            id: &r.id,
            seq: r.seq,
            keys: &r.keys,
            next: &r.next,
        }))
    }

    /// The key event with this id.
    #[must_use]
    pub fn get(&self, id: &Hash) -> Option<KeyEventRef<'_>> {
        self.events().find(|e| e.id == id)
    }

    /// Two valid key events share a `seq`: the next keys leaked.
    #[must_use]
    pub fn compromised(&self) -> bool {
        self.fork.is_some()
    }

    /// Is this key event at or after a fork, so that nobody can tell whether the
    /// owner or a thief made it?
    #[must_use]
    pub fn contested(&self, event: &KeyEventRef<'_>) -> bool {
        self.fork.is_some_and(|f| event.seq >= f)
    }

    /// When the keys of this key event were replaced, if they were.
    ///
    /// After a fork several rotations replace the same key event. The latest time
    /// counts: otherwise a thief with the next keys could void the owner's older
    /// certificates and revocations by forking with an early `created_at`.
    #[must_use]
    pub fn replaced_at(&self, id: &Hash) -> Option<u64> {
        self.rotations.iter().filter(|r| r.prev == *id).map(|r| r.created_at).max()
    }

    /// May something signed at `time` (Unix seconds) with the keys of key event
    /// `id` still count? Not if those keys had already been replaced by then.
    pub fn check_not_superseded(&self, id: &Hash, time: u64) -> Result<(), Error> {
        match self.replaced_at(id) {
            Some(replaced) if time >= replaced => Err(Error::Superseded),
            _ => Ok(()),
        }
    }

    /// The key event holding the identity's current keys. An error if the
    /// identity is compromised, since no branch is authoritative then.
    pub fn current(&self) -> Result<KeyEventRef<'_>, Error> {
        if self.compromised() {
            return Err(Error::Compromised);
        }
        // Without a fork the log is a chain in insertion order.
        Ok(self.events().last().expect("the inception is always there"))
    }
}

impl From<Inception> for KeyLog {
    fn from(inception: Inception) -> Self {
        Self::new(inception)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::DeviceCert;
    use web4_crypto::DeviceKeypair;

    const T0: u64 = 1_800_000_000;

    fn keys() -> HybridKeypair {
        HybridKeypair::generate().unwrap()
    }

    /// `n` successive key pairs and a log holding the inception of the first.
    fn chain(n: usize) -> (Vec<HybridKeypair>, KeyLog) {
        let k: Vec<_> = (0..n).map(|_| keys()).collect();
        let log = Inception::create(&k[0], k[1].public()).unwrap().into();
        (k, log)
    }

    #[test]
    fn rotation_chain_of_three() {
        let (k, mut log) = chain(5);
        assert_eq!(log.current().unwrap().seq, 0);
        for i in 1..=3 {
            let r = Rotation::create(&log, &k[i], k[i + 1].public(), T0).unwrap();
            let back = Rotation::decode(&r.encode()).unwrap();
            assert_eq!(back, r);
            log.add(back.clone()).unwrap();
            log.add(back).unwrap(); // harmless
            let cur = log.current().unwrap();
            assert_eq!((cur.seq, cur.id, cur.keys), (i as u64, r.id(), k[i].public()));
        }
        assert_eq!(log.events().map(|e| e.seq).collect::<Vec<_>>(), [0, 1, 2, 3]);
        assert!(!log.compromised());
    }

    #[test]
    fn rejects_wrong_next_keys() {
        let (k, mut log) = chain(3);
        let other = keys();
        assert!(Rotation::create(&log, &other, k[2].public(), T0).is_err());
        let forged = Rotation::signed(log.id(), 1, log.id().0, T0, &other, k[2].public()).unwrap();
        assert_eq!(
            log.add(forged),
            Err(Error::Invalid("rotation keys are not the ones committed to"))
        );
    }

    #[test]
    fn rejects_rotation_signed_by_old_keys() {
        let (k, mut log) = chain(3);
        // Right new keys, but the signature comes from the keys being replaced.
        let mut r = Rotation::create(&log, &k[1], k[2].public(), T0).unwrap();
        r.signature = k[0].sign(DOMAIN_KEY_EVENT, &r.id).unwrap();
        let r = Rotation::decode(&r.encode()).unwrap();
        assert!(matches!(log.add(r), Err(Error::Crypto(_))));
        assert_eq!(log.current().unwrap().seq, 0);
    }

    #[test]
    fn rejects_broken_links_and_tampering() {
        let (k, mut log) = chain(4);
        let id = log.id();
        let r1 = Rotation::create(&log, &k[1], k[2].public(), T0).unwrap();
        // Wrong seq.
        let gap = Rotation::signed(id, 2, id.0, T0, &k[1], k[2].public()).unwrap();
        assert!(log.add(gap).is_err());
        // Unknown previous key event.
        let lost = Rotation::signed(id, 2, *r1.id(), T0, &k[2], k[3].public()).unwrap();
        assert_eq!(log.add(lost), Err(Error::Missing("previous key event")));
        // Another identity.
        let (_, mut other) = chain(2);
        assert!(other.add(r1.clone()).is_err());
        // A changed next-keys hash breaks the signature.
        let mut wire = r1.encode();
        let i = wire.len() - 3376 - 1;
        wire[i] ^= 1;
        assert!(log.add(Rotation::decode(&wire).unwrap()).is_err());
        // Not rotations at all.
        assert!(Rotation::decode(&[0x80]).is_err());
        assert!(Rotation::decode(&log.inception.encode()).is_err());
        log.add(r1).unwrap();
    }

    #[test]
    fn fork_means_compromised() {
        let (k, mut log) = chain(4);
        let r1 = Rotation::create(&log, &k[1], k[2].public(), T0).unwrap();
        log.add(r1).unwrap();
        // Someone else who holds k[2] rotates too.
        let mine = Rotation::create(&log, &k[2], k[3].public(), T0 + 10).unwrap();
        let thief = Rotation::create(&log, &k[2], keys().public(), T0 + 5).unwrap();
        log.add(mine.clone()).unwrap();
        assert!(!log.compromised());
        log.add(thief.clone()).unwrap();
        assert!(log.compromised());
        assert!(matches!(log.current(), Err(Error::Compromised)));
        assert!(Rotation::create(&log, &k[3], keys().public(), T0).is_err());
        // Both branches are kept; only events from the fork onwards are contested.
        for (id, contested) in
            [(&log.id().0, false), (mine.prev(), false), (mine.id(), true), (thief.id(), true)]
        {
            assert_eq!(log.contested(&log.get(id).unwrap()), contested);
        }
        // Forking cannot move the replacement of the older keys forward.
        assert_eq!(log.replaced_at(mine.prev()), Some(T0 + 10));
        assert_eq!(log.replaced_at(mine.id()), None);
    }

    /// A thief holding only the old keys can backdate, but not sign for later.
    #[test]
    fn certificates_signed_with_replaced_keys() {
        let (k, mut log) = chain(3);
        let before = log.clone();
        let dev = DeviceKeypair::generate().unwrap();
        log.add(Rotation::create(&log, &k[1], k[2].public(), T0).unwrap()).unwrap();
        let cert = |from| DeviceCert::issue(&k[0], &before, dev.public(), "d", from, 100).unwrap();
        cert(T0 - 1).verify(&log).unwrap();
        for from in [T0, T0 + 1, T0 + 1_000_000] {
            cert(from).verify(&before).unwrap();
            assert_eq!(cert(from).verify(&log), Err(Error::Superseded));
        }
        // Only the rotation that replaced those keys matters, not later ones.
        log.add(Rotation::create(&log, &k[2], keys().public(), T0 + 500).unwrap()).unwrap();
        assert_eq!(cert(T0 + 1).verify(&log), Err(Error::Superseded));
    }

    #[test]
    fn certificates_and_rotation() {
        let (k, mut log) = chain(3);
        let dev = DeviceKeypair::generate().unwrap();
        let old = DeviceCert::issue(&k[0], &log, dev.public(), "d", T0, 100).unwrap();
        log.add(Rotation::create(&log, &k[1], k[2].public(), T0 + 50).unwrap()).unwrap();
        // Signed before the rotation: still good until it expires.
        old.verify(&log).unwrap();
        old.check_time(T0 + 99).unwrap();
        assert!(old.check_time(T0 + 100).is_err());
        // The replaced keys cannot issue under the current key event.
        assert!(DeviceCert::issue(&k[0], &log, dev.public(), "d", T0, 100).is_err());
        let new = DeviceCert::issue(&k[1], &log, dev.public(), "d", T0, 100).unwrap();
        assert_eq!(new.key_event_id, *log.current().unwrap().id);
        new.verify(&log).unwrap();
        // A log that lacks the rotation cannot verify it.
        let short = KeyLog::new(log.inception.clone());
        assert_eq!(new.verify(&short), Err(Error::Missing("key event of certificate")));
    }
}
