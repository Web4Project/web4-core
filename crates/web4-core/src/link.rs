//! Linking another device to an identity, and renewing it (spec 3.7).
//!
//! Two strings travel between the devices, by copy and paste for now:
//!
//! | String | From → to | Payload (CBOR array) |
//! |---|---|---|
//! | `w4link1…` | new device → primary | `[1, device key (bytes 32), name (text)]` |
//! | `w4cert1…` | primary → new device | `[1, certificate, inception, [rotation, …]]` (wire forms, as bytes) |
//!
//! Both are bech32m, so typing mistakes are caught. Neither is secret. A link
//! request proves nothing by itself: the person at the primary device must
//! compare the [`fingerprint`] on both screens before approving. A link response
//! is checked in full, because everything in it is signed.

use crate::cbor;
use crate::identity::{DeviceCert, Inception, check_name};
use crate::keylog::{KeyLog, Rotation};
use crate::{Error, IdentityId};
use bech32::primitives::checksum::Checksum;
use bech32::primitives::decode::CheckedHrpstring;
use web4_crypto::{DevicePublicKey, hash};

/// Prefix of link requests.
pub const REQUEST_PREFIX: &str = "w4link";
/// Prefix of link responses.
pub const RESPONSE_PREFIX: &str = "w4cert";
/// Longest string accepted: room for over 100 rotations.
pub const MAX_STRING: usize = 1024 * 1024;

const VERSION: u64 = 1;

/// Bech32m without its 1023-character limit, which a link response far exceeds
/// (post-quantum keys and signatures are large). The same approach as Lightning
/// invoices. Over the limit the checksum still catches mistakes with near
/// certainty; it just no longer *guarantees* catching small ones.
enum LongBech32m {}

impl Checksum for LongBech32m {
    type MidstateRepr = <bech32::Bech32m as Checksum>::MidstateRepr;
    type CorrectionField = <bech32::Bech32m as Checksum>::CorrectionField;
    const ROOT_GENERATOR: Self::CorrectionField = bech32::Bech32m::ROOT_GENERATOR;
    const ROOT_EXPONENTS: core::ops::RangeInclusive<usize> = bech32::Bech32m::ROOT_EXPONENTS;
    const CODE_LENGTH: usize = MAX_STRING;
    const CHECKSUM_LENGTH: usize = bech32::Bech32m::CHECKSUM_LENGTH;
    const GENERATOR_SH: [Self::MidstateRepr; 5] = bech32::Bech32m::GENERATOR_SH;
    const TARGET_RESIDUE: Self::MidstateRepr = bech32::Bech32m::TARGET_RESIDUE;
}

fn to_string(prefix: &str, payload: &[u8]) -> Result<String, Error> {
    bech32::encode::<LongBech32m>(bech32::Hrp::parse_unchecked(prefix), payload)
        .map_err(|_| Error::Invalid("link string too long"))
}

fn from_string(prefix: &str, s: &str) -> Result<Vec<u8>, Error> {
    // Terminals and mail programs wrap long lines.
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if s.len() > MAX_STRING {
        return Err(Error::Invalid("link string too long"));
    }
    let parsed = CheckedHrpstring::new::<LongBech32m>(&s)
        .map_err(|_| Error::Invalid("link string is damaged or incomplete"))?;
    if !parsed.hrp().as_str().eq_ignore_ascii_case(prefix) {
        return Err(Error::Invalid("wrong kind of link string"));
    }
    Ok(parsed.byte_iter().collect())
}

/// Short form of a device key for people to compare: `1a2b-3c4d-5e6f-7a8b`.
#[must_use]
pub fn fingerprint(device: &[u8; 32]) -> String {
    let h = hash(device);
    let part = |i: usize| format!("{:02x}{:02x}", h[i], h[i + 1]);
    [part(0), part(2), part(4), part(6)].join("-")
}

/// A device asking to be linked, or to have its certificate renewed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LinkRequest {
    /// The device's public key.
    pub device: DevicePublicKey,
    /// The name it would like.
    pub name: String,
}

impl LinkRequest {
    /// The `w4link1…` form.
    pub fn to_bech32(&self) -> Result<String, Error> {
        check_name(&self.name)?;
        let mut out = Vec::with_capacity(128);
        cbor::array(&mut out, 3);
        cbor::uint(&mut out, VERSION);
        cbor::bytes(&mut out, self.device.as_bytes());
        cbor::text(&mut out, &self.name);
        to_string(REQUEST_PREFIX, &out)
    }

    /// Parse the `w4link1…` form.
    pub fn from_bech32(s: &str) -> Result<Self, Error> {
        let bytes = from_string(REQUEST_PREFIX, s)?;
        let v = cbor::decode(&bytes)?;
        let f = v.array_of(3)?;
        if f[0].as_uint()? != VERSION {
            return Err(Error::Invalid("unknown link request version"));
        }
        let name = f[2].as_text()?;
        check_name(name)?;
        Ok(Self { device: DevicePublicKey::from_bytes(f[1].as_bytes()?)?, name: name.to_owned() })
    }
}

/// The primary device's answer: a certificate, and what is needed to check it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LinkResponse {
    /// The new device certificate.
    pub cert: DeviceCert,
    /// Wire form of the identity's inception record.
    pub inception: Vec<u8>,
    /// Wire forms of its rotations, oldest first.
    pub rotations: Vec<Vec<u8>>,
}

impl LinkResponse {
    /// The `w4cert1…` form.
    pub fn to_bech32(&self) -> Result<String, Error> {
        let mut out = Vec::with_capacity(10_000);
        cbor::array(&mut out, 4);
        cbor::uint(&mut out, VERSION);
        cbor::bytes(&mut out, &self.cert.encode());
        cbor::bytes(&mut out, &self.inception);
        cbor::array(&mut out, self.rotations.len());
        for r in &self.rotations {
            cbor::bytes(&mut out, r);
        }
        to_string(RESPONSE_PREFIX, &out)
    }

    /// Parse the `w4cert1…` form and verify all of it: the key event log, the
    /// certificate's signature, and that it is for our own `device` key.
    pub fn from_bech32(s: &str, device: &DevicePublicKey) -> Result<Self, Error> {
        let bytes = from_string(RESPONSE_PREFIX, s)?;
        let v = cbor::decode(&bytes)?;
        let f = v.array_of(4)?;
        if f[0].as_uint()? != VERSION {
            return Err(Error::Invalid("unknown link response version"));
        }
        let cert = DeviceCert::decode(f[1].as_bytes()?)?;
        if cert.device != *device {
            return Err(Error::Invalid("certificate is for a different device"));
        }
        let inception = f[2].as_bytes()?.to_vec();
        let mut log = KeyLog::new(Inception::decode(&inception)?);
        let mut rotations = Vec::new();
        for r in f[3].as_array()? {
            let wire = r.as_bytes()?;
            log.add(Rotation::decode(wire)?)?;
            rotations.push(wire.to_vec());
        }
        log.current()?; // refuses a compromised identity
        cert.verify(&log)?;
        Ok(Self { cert, inception, rotations })
    }

    /// The identity the device is linked to.
    #[must_use]
    pub fn identity(&self) -> IdentityId {
        self.cert.identity
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use web4_crypto::{DeviceKeypair, HybridKeypair};

    const T0: u64 = 1_800_000_000;

    /// A response for `dev` from an identity that has rotated `n` times.
    fn response(dev: &DeviceKeypair, n: usize) -> LinkResponse {
        let mut keys = HybridKeypair::generate().unwrap();
        let mut next = HybridKeypair::generate().unwrap();
        let inc = Inception::create(&keys, next.public()).unwrap();
        let mut log = KeyLog::new(inc.clone());
        let mut rotations = Vec::new();
        for _ in 0..n {
            let after = HybridKeypair::generate().unwrap();
            let r = Rotation::create(&log, &next, after.public(), T0).unwrap();
            rotations.push(r.encode());
            log.add(r).unwrap();
            keys = std::mem::replace(&mut next, after);
        }
        let cert = DeviceCert::issue(&keys, &log, dev.public(), "phone", T0, 100).unwrap();
        LinkResponse { cert, inception: inc.encode(), rotations }
    }

    #[test]
    fn checksum_definition_is_sound() {
        LongBech32m::sanity_check();
    }

    #[test]
    fn request_round_trip_and_rejects() {
        let dev = DeviceKeypair::generate().unwrap();
        let r = LinkRequest { device: *dev.public(), name: "Zoë's phone".into() };
        let s = r.to_bech32().unwrap();
        assert!(s.starts_with("w4link1") && s.len() < 120, "{s}");
        assert_eq!(LinkRequest::from_bech32(&s).unwrap(), r);
        assert_eq!(LinkRequest::from_bech32(&s.to_uppercase()).unwrap(), r, "QR codes");
        let wrapped = format!(" {}\n{}\r\n", &s[..40], &s[40..]);
        assert_eq!(LinkRequest::from_bech32(&wrapped).unwrap(), r);
        // Short strings are ordinary bech32m.
        assert!(CheckedHrpstring::new::<bech32::Bech32m>(&s).is_ok());

        let typo = s.replacen(&s[20..21], if &s[20..21] == "q" { "p" } else { "q" }, 1);
        assert!(LinkRequest::from_bech32(&typo).is_err());
        assert!(LinkRequest::from_bech32(&s[..s.len() - 1]).is_err());
        assert!(LinkRequest::from_bech32("").is_err());
        assert!(LinkRequest { name: "a\x1b[2Jb".into(), ..r.clone() }.to_bech32().is_err());
        // The right format with the wrong prefix.
        let id = IdentityId([1; 32]).to_bech32();
        assert_eq!(LinkRequest::from_bech32(&id), Err(Error::Invalid("wrong kind of link string")));
        assert_eq!(fingerprint(dev.public().as_bytes()).len(), 19);
    }

    #[test]
    fn response_round_trip_with_rotations() {
        let dev = DeviceKeypair::generate().unwrap();
        for n in [0, 2] {
            let r = response(&dev, n);
            let s = r.to_bech32().unwrap();
            assert!(s.starts_with("w4cert1"));
            assert_eq!(LinkResponse::from_bech32(&s, dev.public()).unwrap(), r);
        }
    }

    #[test]
    fn rejects_response_for_another_device() {
        let (dev, other) = (DeviceKeypair::generate().unwrap(), DeviceKeypair::generate().unwrap());
        let s = response(&other, 0).to_bech32().unwrap();
        assert_eq!(
            LinkResponse::from_bech32(&s, dev.public()),
            Err(Error::Invalid("certificate is for a different device"))
        );
    }

    #[test]
    fn rejects_tampered_response() {
        let dev = DeviceKeypair::generate().unwrap();
        let good = response(&dev, 1);
        let s = good.to_bech32().unwrap();
        // A changed character fails the checksum.
        let mut typo = s.clone().into_bytes();
        typo[5000] = if typo[5000] == b'q' { b'p' } else { b'q' };
        let typo = String::from_utf8(typo).unwrap();
        assert!(LinkResponse::from_bech32(&typo, dev.public()).is_err());
        // Deliberate changes with a correct checksum fail the signatures.
        let opens =
            |r: &LinkResponse| LinkResponse::from_bech32(&r.to_bech32().unwrap(), dev.public());
        let mut longer = good.clone();
        longer.cert.valid_until += 1_000_000;
        assert!(matches!(opens(&longer), Err(Error::Crypto(_))));
        let mut no_log = good.clone();
        no_log.rotations.clear();
        assert_eq!(opens(&no_log), Err(Error::Missing("key event of certificate")));
        let mut other_identity = good.clone();
        other_identity.inception = response(&dev, 0).inception;
        other_identity.rotations.clear();
        assert!(opens(&other_identity).is_err());
        opens(&good).unwrap();
    }
}
