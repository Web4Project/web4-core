//! Identities and device certificates (spec 3.1 and 3.3).
//!
//! ## Inception record (kind 0)
//!
//! Wire form, a CBOR array of 9 items:
//!
//! | # | Field | Type |
//! |---|---|---|
//! | 0 | version | uint `1` |
//! | 1 | kind | uint `0` (identity key event record) |
//! | 2 | op | uint `0` = inception (rotations: [`crate::keylog`]) |
//! | 3 | seq | uint `0` |
//! | 4 | prev | `null` |
//! | 5 | keys | bytes: current hybrid public key |
//! | 6 | next | bytes(32): BLAKE3 of the next hybrid public key |
//! | 7 | recovery | array (empty in milestone 1) |
//! | 8 | signature | bytes: hybrid signature by `keys` |
//!
//! The **identity ID** is BLAKE3 of the encoding of items 0–7. The signature covers
//! `"web4-keyevent-v1" || id`, proving the creator holds the keys.
//!
//! ## Device certificate (kind 100)
//!
//! Wire form, a CBOR array of 9 items:
//!
//! | # | Field | Type |
//! |---|---|---|
//! | 0 | version | uint `1` |
//! | 1 | kind | uint `100` |
//! | 2 | identity | bytes(32) |
//! | 3 | key_event_id | bytes(32): key event whose current keys signed this |
//! | 4 | device | bytes(32): device Ed25519 public key |
//! | 5 | name | text, at most 64 bytes |
//! | 6 | valid_from | uint, Unix seconds |
//! | 7 | valid_until | uint, Unix seconds, after `valid_from` by at most 30 days |
//! | 8 | signature | bytes: hybrid signature by those keys |
//!
//! The **certificate id** is BLAKE3 of the encoding of items 0–7. The signature
//! covers `"web4-devcert-v1" || id`. Events do not name a certificate: chains
//! belong to the device key, so renewing a certificate keeps the same chain.

use crate::cbor::{self, Value};
use crate::keylog::KeyLog;
use crate::{Error, kind};
use web4_crypto::{DevicePublicKey, Hash, HybridKeypair, HybridPublicKey, HybridSignature, hash};

/// Signature domain for identity key events.
pub const DOMAIN_KEY_EVENT: &str = "web4-keyevent-v1";
/// Signature domain for device certificates.
pub const DOMAIN_DEVICE_CERT: &str = "web4-devcert-v1";
/// Default device certificate lifetime: 14 days.
pub const DEFAULT_CERT_VALIDITY: u64 = 14 * 24 * 60 * 60;
/// Longest device certificate lifetime anyone accepts: 30 days.
pub const MAX_CERT_VALIDITY: u64 = 30 * 24 * 60 * 60;
/// Longest device name, in bytes.
pub const MAX_DEVICE_NAME: usize = 64;
/// Human-readable prefix of identity IDs.
pub const ID_PREFIX: &str = "w4id";

const VERSION: u64 = 1;
const OP_INCEPTION: u64 = 0;

// ---------------------------------------------------------------------------
// Identity ID
// ---------------------------------------------------------------------------

/// Stable identity ID: BLAKE3 of the inception record. Never changes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdentityId(pub Hash);

impl IdentityId {
    /// Parse the `w4id1…` form. Only bech32m with the `w4id` prefix is accepted.
    pub fn from_bech32(s: &str) -> Result<Self, Error> {
        use bech32::primitives::decode::CheckedHrpstring;
        let parsed = CheckedHrpstring::new::<bech32::Bech32m>(s)
            .map_err(|_| Error::Invalid("not a bech32m identity ID"))?;
        if parsed.hrp().as_str() != ID_PREFIX {
            return Err(Error::Invalid("identity ID must start with w4id"));
        }
        let bytes: Vec<u8> = parsed.byte_iter().collect();
        Ok(Self(bytes.try_into().map_err(|_| Error::Invalid("identity ID has wrong length"))?))
    }

    /// The `w4id1…` form.
    #[must_use]
    pub fn to_bech32(&self) -> String {
        let hrp = bech32::Hrp::parse_unchecked(ID_PREFIX);
        bech32::encode::<bech32::Bech32m>(hrp, &self.0).expect("32 bytes always fit")
    }

    /// Short form for display: `w4id1` plus the first 8 data characters.
    #[must_use]
    pub fn short(&self) -> String {
        let full = self.to_bech32();
        format!("{}…", &full[..ID_PREFIX.len() + 1 + 8])
    }
}

impl std::fmt::Display for IdentityId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_bech32())
    }
}

impl std::fmt::Debug for IdentityId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "IdentityId({})", self.short())
    }
}

// ---------------------------------------------------------------------------
// Inception
// ---------------------------------------------------------------------------

/// The first identity key event. Its hash is the identity ID.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Inception {
    keys: HybridPublicKey,
    next: Hash,
    signature: HybridSignature,
}

impl Inception {
    /// Create an inception record for `current` keys, committing to `next` keys.
    pub fn create(current: &HybridKeypair, next: &HybridPublicKey) -> Result<Self, Error> {
        let keys = current.public().clone();
        let next = next.fingerprint();
        let id = hash(&Self::body(&keys, &next));
        let signature = current.sign(DOMAIN_KEY_EVENT, &id)?;
        Ok(Self { keys, next, signature })
    }

    fn body_into(out: &mut Vec<u8>, keys: &HybridPublicKey, next: &Hash, items: usize) {
        cbor::array(out, items);
        cbor::uint(out, VERSION);
        cbor::uint(out, kind::KEY_EVENT);
        cbor::uint(out, OP_INCEPTION);
        cbor::uint(out, 0);
        cbor::null(out);
        cbor::bytes(out, keys.as_bytes());
        cbor::bytes(out, next);
        cbor::array(out, 0);
    }

    fn body(keys: &HybridPublicKey, next: &Hash) -> Vec<u8> {
        let mut out = Vec::with_capacity(2100);
        Self::body_into(&mut out, keys, next, 8);
        out
    }

    /// The identity ID this inception defines.
    #[must_use]
    pub fn id(&self) -> IdentityId {
        IdentityId(hash(&Self::body(&self.keys, &self.next)))
    }

    /// The identity's first keys. After a rotation use [`KeyLog::current`].
    #[must_use]
    pub fn keys(&self) -> &HybridPublicKey {
        &self.keys
    }

    /// Commitment to the next keys.
    #[must_use]
    pub fn next_commitment(&self) -> &Hash {
        &self.next
    }

    /// Check the self-signature.
    pub fn verify(&self) -> Result<(), Error> {
        Ok(self.keys.verify(DOMAIN_KEY_EVENT, &self.id().0, &self.signature)?)
    }

    /// Wire form (9-item CBOR array).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(5500);
        Self::body_into(&mut out, &self.keys, &self.next, 9);
        cbor::bytes(&mut out, self.signature.as_bytes());
        out
    }

    /// Parse the wire form and verify it. Rejects anything non-canonical.
    pub fn decode(wire: &[u8]) -> Result<Self, Error> {
        let v = cbor::decode(wire)?;
        let f = v.array_of(9)?;
        if f[0].as_uint()? != VERSION
            || f[1].as_uint()? != kind::KEY_EVENT
            || f[2].as_uint()? != OP_INCEPTION
            || f[3].as_uint()? != 0
            || f[4] != Value::Null
            || !f[7].as_array()?.is_empty()
        {
            return Err(Error::Invalid("not a milestone-1 inception record"));
        }
        let me = Self {
            keys: HybridPublicKey::from_bytes(f[5].as_bytes()?)?,
            next: f[6].as_fixed()?,
            signature: HybridSignature::from_bytes(f[8].as_bytes()?)?,
        };
        if me.encode() != wire {
            return Err(Error::Encoding(cbor::Error::NonCanonical));
        }
        me.verify()?;
        Ok(me)
    }
}

// ---------------------------------------------------------------------------
// Device certificates
// ---------------------------------------------------------------------------

/// A device certificate: the identity vouches for a device key for a time window.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DeviceCert {
    /// Identity that issued the certificate.
    pub identity: IdentityId,
    /// Id of the key event whose keys signed this certificate.
    pub key_event_id: Hash,
    /// The certified device key.
    pub device: DevicePublicKey,
    /// Human-readable device name.
    pub name: String,
    /// Start of validity (Unix seconds).
    pub valid_from: u64,
    /// End of validity (Unix seconds, exclusive).
    pub valid_until: u64,
    signature: HybridSignature,
}

impl DeviceCert {
    /// Issue a certificate for `device`, signed with the identity's current keys
    /// (`identity_keys` must be exactly those), valid from `valid_from` for
    /// `validity` seconds.
    pub fn issue(
        identity_keys: &HybridKeypair,
        log: &KeyLog,
        device: &DevicePublicKey,
        name: &str,
        valid_from: u64,
        validity: u64,
    ) -> Result<Self, Error> {
        let current = log.current()?;
        if identity_keys.public() != current.keys {
            return Err(Error::Invalid("not the identity's current keys"));
        }
        Self::signed(identity_keys, log.id(), *current.id, device, name, valid_from, validity)
    }

    /// Build and sign a certificate without checking the keys against a log.
    fn signed(
        identity_keys: &HybridKeypair,
        identity: IdentityId,
        key_event_id: Hash,
        device: &DevicePublicKey,
        name: &str,
        valid_from: u64,
        validity: u64,
    ) -> Result<Self, Error> {
        check_name(name)?;
        let valid_until =
            valid_from.checked_add(validity).ok_or(Error::Invalid("validity overflows"))?;
        check_window(valid_from, valid_until)?;
        let mut cert = Self {
            identity,
            key_event_id,
            device: *device,
            name: name.to_owned(),
            valid_from,
            valid_until,
            signature: HybridSignature::from_bytes(&[0; web4_crypto::HYBRID_SIGNATURE_LEN])?,
        };
        cert.signature = identity_keys.sign(DOMAIN_DEVICE_CERT, &cert.id())?;
        Ok(cert)
    }

    /// Certificate id: BLAKE3 of every field except the signature.
    #[must_use]
    pub fn id(&self) -> Hash {
        hash(&self.body(8))
    }

    /// Check the certificate was signed by the keys of the key event it names, and
    /// that this key event is in the identity's log. If those keys were replaced
    /// later, the certificate must start before that ([`Error::Superseded`]
    /// otherwise). Does **not** check the time window (see
    /// [`Self::check_time`]) or whether the key event is contested (see
    /// [`KeyLog::contested`]).
    pub fn verify(&self, log: &KeyLog) -> Result<(), Error> {
        if log.id() != self.identity {
            return Err(Error::Invalid("certificate belongs to a different identity"));
        }
        let key_event =
            log.get(&self.key_event_id).ok_or(Error::Missing("key event of certificate"))?;
        log.check_not_superseded(&self.key_event_id, self.valid_from)?;
        Ok(key_event.keys.verify(DOMAIN_DEVICE_CERT, &self.id(), &self.signature)?)
    }

    /// Is `t` (Unix seconds) inside the validity window `[valid_from, valid_until)`?
    pub fn check_time(&self, t: u64) -> Result<(), Error> {
        if t < self.valid_from {
            return Err(Error::Invalid("certificate not yet valid"));
        }
        if t >= self.valid_until {
            return Err(Error::Invalid("certificate expired"));
        }
        Ok(())
    }

    fn body(&self, items: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(3500);
        cbor::array(&mut out, items);
        cbor::uint(&mut out, VERSION);
        cbor::uint(&mut out, kind::DEVICE_CERT);
        cbor::bytes(&mut out, &self.identity.0);
        cbor::bytes(&mut out, &self.key_event_id);
        cbor::bytes(&mut out, self.device.as_bytes());
        cbor::text(&mut out, &self.name);
        cbor::uint(&mut out, self.valid_from);
        cbor::uint(&mut out, self.valid_until);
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
        if f[0].as_uint()? != VERSION || f[1].as_uint()? != kind::DEVICE_CERT {
            return Err(Error::Invalid("not a device certificate"));
        }
        let name = f[5].as_text()?;
        check_name(name)?;
        let me = Self {
            identity: IdentityId(f[2].as_fixed()?),
            key_event_id: f[3].as_fixed()?,
            device: DevicePublicKey::from_bytes(f[4].as_bytes()?)?,
            name: name.to_owned(),
            valid_from: f[6].as_uint()?,
            valid_until: f[7].as_uint()?,
            signature: HybridSignature::from_bytes(f[8].as_bytes()?)?,
        };
        check_window(me.valid_from, me.valid_until)?;
        if me.encode() != wire {
            return Err(Error::Encoding(cbor::Error::NonCanonical));
        }
        Ok(me)
    }
}

fn check_window(valid_from: u64, valid_until: u64) -> Result<(), Error> {
    match valid_until.checked_sub(valid_from) {
        None | Some(0) => Err(Error::Invalid("certificate window is empty")),
        Some(n) if n > MAX_CERT_VALIDITY => {
            Err(Error::Invalid("certificate lasts longer than 30 days"))
        }
        Some(_) => Ok(()),
    }
}

pub(crate) fn check_name(name: &str) -> Result<(), Error> {
    if name.len() > MAX_DEVICE_NAME || name.chars().any(char::is_control) {
        return Err(Error::Invalid("device name too long or has control characters"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use web4_crypto::DeviceKeypair;

    const T0: u64 = 1_800_000_000;

    fn identity() -> (HybridKeypair, KeyLog) {
        let (keys, inc) = inception();
        (keys, inc.into())
    }

    fn inception() -> (HybridKeypair, Inception) {
        let cur = HybridKeypair::generate().unwrap();
        let next = HybridKeypair::generate().unwrap();
        let inc = Inception::create(&cur, next.public()).unwrap();
        (cur, inc)
    }

    #[test]
    fn same_inception_same_id() {
        let (_, inc) = inception();
        let wire = inc.encode();
        let again = Inception::decode(&wire).unwrap();
        assert_eq!(inc.id(), again.id());
        assert_eq!(inc.id(), Inception::decode(&wire).unwrap().id());
        // id = hash(body): the 8-item array (header 0x88) without the signature.
        let mut body = vec![0x88];
        body.extend_from_slice(&wire[1..wire.len() - 3376]);
        assert_eq!(inc.id().0, hash(&body));
        // Recreating from the same keys gives the same ID too.
        let cur = HybridKeypair::generate().unwrap();
        let next = HybridKeypair::generate().unwrap();
        let a = Inception::create(&cur, next.public()).unwrap();
        let b = Inception::create(&cur, next.public()).unwrap();
        assert_eq!(a.id(), b.id());
    }

    #[test]
    fn bech32_round_trip_and_rejects() {
        let (_, inc) = inception();
        let id = inc.id();
        let s = id.to_bech32();
        assert!(s.starts_with("w4id1"));
        assert_eq!(IdentityId::from_bech32(&s).unwrap(), id);
        // Flip one character: checksum fails.
        let mut bad = s.clone().into_bytes();
        let last = bad.len() - 1;
        bad[last] = if bad[last] == b'q' { b'p' } else { b'q' };
        assert!(IdentityId::from_bech32(std::str::from_utf8(&bad).unwrap()).is_err());
        // Wrong prefix and plain bech32 (not bech32m).
        let other = bech32::encode::<bech32::Bech32m>(bech32::Hrp::parse("npub").unwrap(), &id.0);
        assert!(IdentityId::from_bech32(&other.unwrap()).is_err());
        let legacy = bech32::encode::<bech32::Bech32>(bech32::Hrp::parse("w4id").unwrap(), &id.0);
        assert!(IdentityId::from_bech32(&legacy.unwrap()).is_err());
    }

    #[test]
    fn rejects_tampered_inception() {
        let (_, inc) = inception();
        let mut wire = inc.encode();
        let i = wire.len() - 4000; // inside the key bytes
        wire[i] ^= 1;
        assert!(Inception::decode(&wire).is_err());
    }

    #[test]
    fn cert_round_trip() {
        let (keys, log) = identity();
        let dev = DeviceKeypair::generate().unwrap();
        let cert =
            DeviceCert::issue(&keys, &log, dev.public(), "laptop", T0, DEFAULT_CERT_VALIDITY)
                .unwrap();
        let back = DeviceCert::decode(&cert.encode()).unwrap();
        assert_eq!(back, cert);
        assert_eq!(back.id(), cert.id());
        back.verify(&log).unwrap();
        back.check_time(T0).unwrap();
        back.check_time(T0 + DEFAULT_CERT_VALIDITY - 1).unwrap();
    }

    #[test]
    fn rejects_tampered_cert() {
        let (keys, log) = identity();
        let dev = DeviceKeypair::generate().unwrap();
        let mut cert = DeviceCert::issue(&keys, &log, dev.public(), "phone", T0, 3600).unwrap();
        cert.valid_until += 1_000_000; // extend own validity
        assert!(cert.verify(&log).is_err());

        let cert = DeviceCert::issue(&keys, &log, dev.public(), "phone", T0, 3600).unwrap();
        let mut wire = cert.encode();
        let pos = wire.windows(5).position(|w| w == b"phone").unwrap();
        wire[pos] = b'P';
        assert!(DeviceCert::decode(&wire).unwrap().verify(&log).is_err());
    }

    #[test]
    fn rejects_cert_from_other_identity() {
        let (keys_a, log_a) = identity();
        let (keys_b, log_b) = identity();
        let dev = DeviceKeypair::generate().unwrap();
        // B signs a certificate that claims to be from A.
        assert!(DeviceCert::issue(&keys_b, &log_a, dev.public(), "x", T0, 60).is_err());
        let a = log_a.id();
        let forged = DeviceCert::signed(&keys_b, a, a.0, dev.public(), "x", T0, 60).unwrap();
        assert!(forged.verify(&log_a).is_err());
        // A's genuine certificate does not verify against B's identity.
        let genuine = DeviceCert::issue(&keys_a, &log_a, dev.public(), "x", T0, 60).unwrap();
        assert!(genuine.verify(&log_b).is_err());
    }

    #[test]
    fn rejects_expired_and_early_cert() {
        let (keys, log) = identity();
        let dev = DeviceKeypair::generate().unwrap();
        let cert = DeviceCert::issue(&keys, &log, dev.public(), "x", T0, 100).unwrap();
        assert!(cert.check_time(T0 - 1).is_err());
        assert!(cert.check_time(T0 + 100).is_err());
        assert!(cert.check_time(T0 + 10_000).is_err());
    }

    #[test]
    fn rejects_bad_cert_fields() {
        let (keys, log) = identity();
        let dev = DeviceKeypair::generate().unwrap();
        assert!(DeviceCert::issue(&keys, &log, dev.public(), &"n".repeat(65), T0, 60).is_err());
        assert!(DeviceCert::issue(&keys, &log, dev.public(), "a\nb", T0, 60).is_err());
        assert!(DeviceCert::issue(&keys, &log, dev.public(), "x", T0, 0).is_err());
        assert!(DeviceCert::decode(&[0x80]).is_err());
    }

    #[test]
    fn rejects_cert_over_30_days() {
        const DAY: u64 = 24 * 60 * 60;
        let (keys, log) = identity();
        let dev = DeviceKeypair::generate().unwrap();
        let issue = |days| DeviceCert::issue(&keys, &log, dev.public(), "x", T0, days * DAY);
        let longest = issue(30).unwrap();
        DeviceCert::decode(&longest.encode()).unwrap().verify(&log).unwrap();
        let too_long = Error::Invalid("certificate lasts longer than 30 days");
        assert_eq!(issue(31), Err(too_long.clone()));
        // Properly signed by someone who ignores the limit.
        let mut forged = longest;
        forged.valid_until += DAY;
        forged.signature = keys.sign(DOMAIN_DEVICE_CERT, &forged.id()).unwrap();
        forged.verify(&log).unwrap();
        assert_eq!(DeviceCert::decode(&forged.encode()), Err(too_long));
    }
}
