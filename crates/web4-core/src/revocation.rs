//! Device revocation (spec 3.6): cut a device off before its certificate expires.
//!
//! Wire form, a CBOR array of 9 items:
//!
//! | # | Field | Type |
//! |---|---|---|
//! | 0 | version | uint `1` |
//! | 1 | kind | uint `101` |
//! | 2 | identity | bytes(32) |
//! | 3 | key_event_id | bytes(32): key event whose keys signed this |
//! | 4 | created_at | uint, claimed time of the revocation in Unix seconds |
//! | 5 | device | bytes(32): device Ed25519 public key |
//! | 6 | revoked_from | uint, Unix seconds |
//! | 7 | reason | text, at most 64 bytes; informational only |
//! | 8 | signature | bytes: hybrid signature by those keys |
//!
//! The **id** is BLAKE3 of the encoding of items 0–7, and the signature covers
//! `"web4-revoke-v1" || id`.
//!
//! Events from the device with `created_at` at or after `revoked_from` no longer
//! count; earlier ones stay valid. Revocations are permanent. If a device was
//! revoked more than once, the earliest `revoked_from` applies.

use crate::cbor;
use crate::identity::IdentityId;
use crate::keylog::KeyLog;
use crate::{Error, kind};
use web4_crypto::{DevicePublicKey, Hash, HybridKeypair, HybridSignature, hash};

/// Signature domain for device revocations.
pub const DOMAIN_REVOCATION: &str = "web4-revoke-v1";
/// Longest reason, in bytes.
pub const MAX_REASON: usize = 64;

const VERSION: u64 = 1;

/// An identity's statement that one of its devices is no longer trusted.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Revocation {
    /// Identity the device belonged to.
    pub identity: IdentityId,
    /// Id of the key event whose keys signed this.
    pub key_event_id: Hash,
    /// Claimed time of the revocation (Unix seconds). If the keys that signed it
    /// had been replaced by then, it does not count.
    pub created_at: u64,
    /// The revoked device key.
    pub device: DevicePublicKey,
    /// Events created at or after this time (Unix seconds) are rejected.
    pub revoked_from: u64,
    /// Short explanation such as `lost`. Not checked for control characters:
    /// clean it up before showing it.
    pub reason: String,
    signature: HybridSignature,
}

impl Revocation {
    /// Revoke `device`, signed with the identity's current keys.
    pub fn create(
        identity_keys: &HybridKeypair,
        log: &KeyLog,
        created_at: u64,
        device: &DevicePublicKey,
        revoked_from: u64,
        reason: &str,
    ) -> Result<Self, Error> {
        let current = log.current()?;
        if identity_keys.public() != current.keys {
            return Err(Error::Invalid("not the identity's current keys"));
        }
        check_reason(reason)?;
        let mut me = Self {
            identity: log.id(),
            key_event_id: *current.id,
            created_at,
            device: *device,
            revoked_from,
            reason: reason.to_owned(),
            signature: HybridSignature::from_bytes(&[0; web4_crypto::HYBRID_SIGNATURE_LEN])?,
        };
        me.signature = identity_keys.sign(DOMAIN_REVOCATION, &me.id())?;
        Ok(me)
    }

    /// Revocation id: BLAKE3 of every field except the signature.
    #[must_use]
    pub fn id(&self) -> Hash {
        hash(&self.body(8))
    }

    /// Check the revocation was signed by the keys of the key event it names, and
    /// that this key event is in the identity's log and had not been replaced yet.
    pub fn verify(&self, log: &KeyLog) -> Result<(), Error> {
        if log.id() != self.identity {
            return Err(Error::Invalid("revocation belongs to a different identity"));
        }
        let key_event =
            log.get(&self.key_event_id).ok_or(Error::Missing("key event of revocation"))?;
        log.check_not_superseded(&self.key_event_id, self.created_at)?;
        Ok(key_event.keys.verify(DOMAIN_REVOCATION, &self.id(), &self.signature)?)
    }

    fn body(&self, items: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(3600);
        cbor::array(&mut out, items);
        cbor::uint(&mut out, VERSION);
        cbor::uint(&mut out, kind::DEVICE_REVOCATION);
        cbor::bytes(&mut out, &self.identity.0);
        cbor::bytes(&mut out, &self.key_event_id);
        cbor::uint(&mut out, self.created_at);
        cbor::bytes(&mut out, self.device.as_bytes());
        cbor::uint(&mut out, self.revoked_from);
        cbor::text(&mut out, &self.reason);
        out
    }

    /// Wire form (9-item CBOR array).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.body(9);
        cbor::bytes(&mut out, self.signature.as_bytes());
        out
    }

    /// Parse the wire form (shape and canonical encoding only; call
    /// [`Self::verify`] to check the signature).
    pub fn decode(wire: &[u8]) -> Result<Self, Error> {
        let v = cbor::decode(wire)?;
        let f = v.array_of(9)?;
        if f[0].as_uint()? != VERSION || f[1].as_uint()? != kind::DEVICE_REVOCATION {
            return Err(Error::Invalid("not a device revocation"));
        }
        let reason = f[7].as_text()?;
        check_reason(reason)?;
        let me = Self {
            identity: IdentityId(f[2].as_fixed()?),
            key_event_id: f[3].as_fixed()?,
            created_at: f[4].as_uint()?,
            device: DevicePublicKey::from_bytes(f[5].as_bytes()?)?,
            revoked_from: f[6].as_uint()?,
            reason: reason.to_owned(),
            signature: HybridSignature::from_bytes(f[8].as_bytes()?)?,
        };
        if me.encode() != wire {
            return Err(Error::Encoding(cbor::Error::NonCanonical));
        }
        Ok(me)
    }
}

fn check_reason(reason: &str) -> Result<(), Error> {
    if reason.len() > MAX_REASON {
        return Err(Error::Invalid("revocation reason longer than 64 bytes"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Inception;
    use crate::keylog::Rotation;
    use web4_crypto::DeviceKeypair;

    const T0: u64 = 1_800_000_000;

    fn identity() -> (HybridKeypair, HybridKeypair, KeyLog) {
        let cur = HybridKeypair::generate().unwrap();
        let next = HybridKeypair::generate().unwrap();
        let log = Inception::create(&cur, next.public()).unwrap().into();
        (cur, next, log)
    }

    #[test]
    fn round_trip_and_tampering() {
        let (keys, _, log) = identity();
        let dev = DeviceKeypair::generate().unwrap();
        let r = Revocation::create(&keys, &log, T0, dev.public(), T0, "lost").unwrap();
        let wire = r.encode();
        let back = Revocation::decode(&wire).unwrap();
        assert_eq!(back, r);
        back.verify(&log).unwrap();

        let mut later = r.clone();
        later.revoked_from += 1;
        assert!(later.verify(&log).is_err());
        let mut bad = wire.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(Revocation::decode(&bad).unwrap().verify(&log).is_err());
        assert!(Revocation::decode(&wire[..wire.len() - 1]).is_err());
        assert!(Revocation::decode(&[0x80]).is_err());
    }

    #[test]
    fn rejects_long_reason() {
        let (keys, _, log) = identity();
        let dev = DeviceKeypair::generate().unwrap();
        let make = |s: &str| Revocation::create(&keys, &log, T0, dev.public(), T0, s);
        assert!(make(&"é".repeat(33)).is_err());
        let mut r = make(&"é".repeat(32)).unwrap();
        Revocation::decode(&r.encode()).unwrap();
        r.reason.push('x');
        assert!(Revocation::decode(&r.encode()).is_err());
    }

    #[test]
    fn only_the_identity_can_revoke() {
        let (keys, next, mut log) = identity();
        let (other_keys, _, other_log) = identity();
        let dev = DeviceKeypair::generate().unwrap();
        assert!(Revocation::create(&other_keys, &log, T0, dev.public(), T0, "").is_err());
        // Another identity's genuine revocation, relabelled as ours.
        let mut r = Revocation::create(&other_keys, &other_log, T0, dev.public(), T0, "").unwrap();
        assert!(r.verify(&log).is_err());
        (r.identity, r.key_event_id) = (log.id(), log.id().0);
        assert!(matches!(r.verify(&log), Err(Error::Crypto(_))));
        // After a rotation the new keys sign, and the log must contain it.
        let old_log = log.clone();
        log.add(Rotation::create(&log, &next, keys.public(), T0).unwrap()).unwrap();
        assert!(Revocation::create(&keys, &log, T0, dev.public(), T0, "").is_err());
        let r = Revocation::create(&next, &log, T0, dev.public(), T0, "").unwrap();
        r.verify(&log).unwrap();
        assert_eq!(r.verify(&old_log), Err(Error::Missing("key event of revocation")));
        // The old keys can no longer revoke, whatever `revoked_from` says.
        let old = |at| Revocation::create(&keys, &old_log, at, dev.public(), 0, "").unwrap();
        old(T0).verify(&old_log).unwrap();
        assert_eq!(old(T0).verify(&log), Err(Error::Superseded));
        old(T0 - 1).verify(&log).unwrap();
    }
}
