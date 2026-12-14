//! Web4 cryptography (spec section 2).
//!
//! A small, safe wrapper around the approved crates so the rest of the code never
//! touches raw primitives:
//!
//! - [`hash`]: BLAKE3, 32-byte output.
//! - [`HybridKeypair`]: ML-DSA-65 + Ed25519. Used for identity keys and device
//!   certificates. A [`HybridSignature`] is valid only if **both** halves verify.
//! - [`DeviceKeypair`]: Ed25519. Used to sign individual events.
//!
//! Every signature covers `domain || hash`, where `domain` is an ASCII label such
//! as `web4-event-v1` and `hash` is exactly 32 bytes. Because the hash length is
//! fixed, the signed message is unambiguous, and a signature made for one domain
//! never verifies for another.
//!
//! Secret keys are kept as 32-byte seeds and are wiped from memory on drop.

use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Seed, SigningKey as MlSigningKey};
use ml_dsa::{Keypair as _, Signature as MlSignature, VerifyingKey as MlVerifyingKey};
use zeroize::{Zeroize, Zeroizing};

/// Length of a BLAKE3 hash.
pub const HASH_LEN: usize = 32;
/// A 32-byte BLAKE3 hash.
pub type Hash = [u8; HASH_LEN];

/// ML-DSA-65 public key length (FIPS 204).
pub const MLDSA_PUBLIC_LEN: usize = 1952;
/// ML-DSA-65 signature length (FIPS 204).
pub const MLDSA_SIGNATURE_LEN: usize = 3309;
/// Ed25519 public key length.
pub const ED25519_PUBLIC_LEN: usize = 32;
/// Ed25519 signature length.
pub const ED25519_SIGNATURE_LEN: usize = 64;
/// Hybrid public key: ML-DSA-65 key followed by Ed25519 key.
pub const HYBRID_PUBLIC_LEN: usize = MLDSA_PUBLIC_LEN + ED25519_PUBLIC_LEN;
/// Hybrid signature: ML-DSA-65 signature followed by Ed25519 signature.
pub const HYBRID_SIGNATURE_LEN: usize = MLDSA_SIGNATURE_LEN + ED25519_SIGNATURE_LEN;
/// Hybrid secret: ML-DSA-65 seed followed by Ed25519 seed.
pub const HYBRID_SECRET_LEN: usize = 64;
/// Device secret: Ed25519 seed.
pub const DEVICE_SECRET_LEN: usize = 32;

/// Longest accepted domain label.
pub const MAX_DOMAIN_LEN: usize = 64;

/// Everything that can go wrong in this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The operating system could not supply random bytes.
    Random,
    /// A key or signature had the wrong length or an invalid encoding.
    Malformed,
    /// A domain label was empty, too long, or not printable ASCII.
    BadDomain,
    /// The signature does not match.
    BadSignature,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Error::Random => "system random number generator failed",
            Error::Malformed => "malformed key or signature",
            Error::BadDomain => "invalid signature domain",
            Error::BadSignature => "signature does not verify",
        })
    }
}

impl std::error::Error for Error {}

/// BLAKE3 hash of `data`.
#[must_use]
pub fn hash(data: &[u8]) -> Hash {
    *blake3::hash(data).as_bytes()
}

/// BLAKE3 hash of several pieces, as if they were concatenated.
#[must_use]
pub fn hash_parts(parts: &[&[u8]]) -> Hash {
    let mut h = blake3::Hasher::new();
    for p in parts {
        h.update(p);
    }
    *h.finalize().as_bytes()
}

/// Fill `buf` with secure random bytes from the operating system.
pub fn random_bytes(buf: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(buf).map_err(|_| Error::Random)
}

/// Build the signed message `domain || hash` on the stack.
fn message(domain: &str, hash: &Hash) -> Result<([u8; MAX_DOMAIN_LEN + HASH_LEN], usize), Error> {
    let d = domain.as_bytes();
    if d.is_empty() || d.len() > MAX_DOMAIN_LEN || !d.iter().all(|b| (0x21..=0x7e).contains(b)) {
        return Err(Error::BadDomain);
    }
    let mut buf = [0u8; MAX_DOMAIN_LEN + HASH_LEN];
    buf[..d.len()].copy_from_slice(d);
    buf[d.len()..d.len() + HASH_LEN].copy_from_slice(hash);
    Ok((buf, d.len() + HASH_LEN))
}

fn random_seed() -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut s = Zeroizing::new([0u8; 32]);
    random_bytes(s.as_mut())?;
    Ok(s)
}

// ---------------------------------------------------------------------------
// Hybrid keys (ML-DSA-65 + Ed25519)
// ---------------------------------------------------------------------------

/// Identity keypair: ML-DSA-65 + Ed25519. Secret parts are wiped on drop.
///
/// ML-DSA signatures are **hedged** (FIPS 204 default: fresh randomness is mixed
/// in), so signing the same message twice gives different, equally valid
/// signatures. [`Self::deterministic_for_test_vectors`] switches a keypair to the
/// deterministic variant; use it only to generate reproducible test vectors.
pub struct HybridKeypair {
    ml: Box<MlSigningKey<MlDsa65>>,
    ed: EdSigningKey,
    public: HybridPublicKey,
    deterministic: bool,
}

impl HybridKeypair {
    /// Generate a new random keypair.
    pub fn generate() -> Result<Self, Error> {
        let mut secret = Zeroizing::new([0u8; HYBRID_SECRET_LEN]);
        secret[..32].copy_from_slice(random_seed()?.as_ref());
        secret[32..].copy_from_slice(random_seed()?.as_ref());
        Ok(Self::from_secret_bytes(&secret))
    }

    /// Rebuild a keypair from the 64 bytes returned by [`Self::secret_bytes`].
    #[must_use]
    pub fn from_secret_bytes(secret: &[u8; HYBRID_SECRET_LEN]) -> Self {
        let mut ml_seed = Seed::default();
        ml_seed.copy_from_slice(&secret[..32]);
        let ml = Box::new(MlSigningKey::<MlDsa65>::from_seed(&ml_seed));
        ml_seed.zeroize();
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        ed_seed.copy_from_slice(&secret[32..]);
        let ed = EdSigningKey::from_bytes(&ed_seed);

        let mut bytes = Box::new([0u8; HYBRID_PUBLIC_LEN]);
        bytes[..MLDSA_PUBLIC_LEN].copy_from_slice(&ml.verifying_key().encode());
        bytes[MLDSA_PUBLIC_LEN..].copy_from_slice(ed.verifying_key().as_bytes());
        let public = HybridPublicKey::from_bytes(&bytes[..]).expect("freshly encoded key is valid");
        Self { ml, ed, public, deterministic: false }
    }

    /// The 64-byte secret (ML-DSA seed || Ed25519 seed). Handle with care.
    #[must_use]
    pub fn secret_bytes(&self) -> Zeroizing<[u8; HYBRID_SECRET_LEN]> {
        let mut out = Zeroizing::new([0u8; HYBRID_SECRET_LEN]);
        out[..32].copy_from_slice(self.ml.as_seed());
        out[32..].copy_from_slice(self.ed.as_bytes());
        out
    }

    /// The public half.
    #[must_use]
    pub fn public(&self) -> &HybridPublicKey {
        &self.public
    }

    /// Use deterministic ML-DSA signing. **Only for generating test vectors**:
    /// real keys must use the default hedged signing (spec section 2).
    #[must_use]
    pub fn deterministic_for_test_vectors(mut self) -> Self {
        self.deterministic = true;
        self
    }

    /// Sign `domain || hash` with both algorithms.
    pub fn sign(&self, domain: &str, hash: &Hash) -> Result<HybridSignature, Error> {
        let (buf, len) = message(domain, hash)?;
        let msg = &buf[..len];
        let key = self.ml.expanded_key();
        let ml_sig = if self.deterministic {
            key.sign_deterministic(msg, &[])
        } else {
            key.sign_randomized(msg, &[], &mut getrandom::SysRng)
        }
        .map_err(|_| Error::Random)?;
        let ed_sig = self.ed.sign(msg);
        let mut out = Box::new([0u8; HYBRID_SIGNATURE_LEN]);
        out[..MLDSA_SIGNATURE_LEN].copy_from_slice(&ml_sig.encode());
        out[MLDSA_SIGNATURE_LEN..].copy_from_slice(&ed_sig.to_bytes());
        Ok(HybridSignature(out))
    }
}

impl std::fmt::Debug for HybridKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridKeypair").field("public", &self.public).finish_non_exhaustive()
    }
}

/// Hybrid public key (ML-DSA-65 || Ed25519), parsed once and ready to verify.
#[derive(Clone)]
pub struct HybridPublicKey {
    bytes: Box<[u8; HYBRID_PUBLIC_LEN]>,
    ml: Box<MlVerifyingKey<MlDsa65>>,
    ed: EdVerifyingKey,
}

impl HybridPublicKey {
    /// Parse a hybrid public key from its byte form.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let bytes: Box<[u8; HYBRID_PUBLIC_LEN]> =
            Box::new(bytes.try_into().map_err(|_| Error::Malformed)?);
        let ml_enc = EncodedVerifyingKey::<MlDsa65>::try_from(&bytes[..MLDSA_PUBLIC_LEN])
            .map_err(|_| Error::Malformed)?;
        let ml = Box::new(MlVerifyingKey::<MlDsa65>::decode(&ml_enc));
        // Reject non-canonical ML-DSA key encodings.
        if ml.encode().as_slice() != &bytes[..MLDSA_PUBLIC_LEN] {
            return Err(Error::Malformed);
        }
        let ed_bytes: [u8; 32] =
            bytes[MLDSA_PUBLIC_LEN..].try_into().map_err(|_| Error::Malformed)?;
        let ed = EdVerifyingKey::from_bytes(&ed_bytes).map_err(|_| Error::Malformed)?;
        if ed.is_weak() {
            return Err(Error::Malformed);
        }
        Ok(Self { bytes, ml, ed })
    }

    /// Byte form (ML-DSA-65 key || Ed25519 key).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; HYBRID_PUBLIC_LEN] {
        &self.bytes
    }

    /// BLAKE3 hash of the byte form. Used for pre-rotation commitments.
    #[must_use]
    pub fn fingerprint(&self) -> Hash {
        hash(&self.bytes[..])
    }

    /// Verify a hybrid signature. Both the ML-DSA and the Ed25519 half must be valid.
    pub fn verify(&self, domain: &str, hash: &Hash, sig: &HybridSignature) -> Result<(), Error> {
        let (buf, len) = message(domain, hash)?;
        let msg = &buf[..len];
        let ml_enc = EncodedSignature::<MlDsa65>::try_from(&sig.0[..MLDSA_SIGNATURE_LEN])
            .map_err(|_| Error::Malformed)?;
        let ml_ok = MlSignature::<MlDsa65>::decode(&ml_enc)
            .is_some_and(|s| self.ml.verify_with_context(msg, &[], &s));
        let ed_bytes: [u8; 64] =
            sig.0[MLDSA_SIGNATURE_LEN..].try_into().map_err(|_| Error::Malformed)?;
        let ed_ok =
            self.ed.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(&ed_bytes)).is_ok();
        if ml_ok & ed_ok { Ok(()) } else { Err(Error::BadSignature) }
    }
}

impl PartialEq for HybridPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}
impl Eq for HybridPublicKey {}

impl std::fmt::Debug for HybridPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HybridPublicKey({})", hex8(&self.fingerprint()))
    }
}

/// Hybrid signature (ML-DSA-65 || Ed25519).
#[derive(Clone, PartialEq, Eq)]
pub struct HybridSignature(Box<[u8; HYBRID_SIGNATURE_LEN]>);

impl HybridSignature {
    /// Parse from bytes (length check only; validity is checked by `verify`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self(Box::new(bytes.try_into().map_err(|_| Error::Malformed)?)))
    }

    /// Byte form.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; HYBRID_SIGNATURE_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for HybridSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HybridSignature({})", hex8(&hash(&self.0[..])))
    }
}

// ---------------------------------------------------------------------------
// Device keys (Ed25519)
// ---------------------------------------------------------------------------

/// Device keypair (Ed25519). The secret is wiped on drop.
pub struct DeviceKeypair {
    key: EdSigningKey,
    public: DevicePublicKey,
}

impl DeviceKeypair {
    /// Generate a new random device key.
    pub fn generate() -> Result<Self, Error> {
        Ok(Self::from_secret_bytes(&*random_seed()?))
    }

    /// Rebuild from the 32-byte seed returned by [`Self::secret_bytes`].
    #[must_use]
    pub fn from_secret_bytes(secret: &[u8; DEVICE_SECRET_LEN]) -> Self {
        let key = EdSigningKey::from_bytes(secret);
        let vk = key.verifying_key();
        Self { public: DevicePublicKey { bytes: vk.to_bytes(), key: vk }, key }
    }

    /// The 32-byte secret seed. Handle with care.
    #[must_use]
    pub fn secret_bytes(&self) -> Zeroizing<[u8; DEVICE_SECRET_LEN]> {
        Zeroizing::new(*self.key.as_bytes())
    }

    /// The public half.
    #[must_use]
    pub fn public(&self) -> &DevicePublicKey {
        &self.public
    }

    /// Sign `domain || hash`.
    pub fn sign(&self, domain: &str, hash: &Hash) -> Result<DeviceSignature, Error> {
        let (buf, len) = message(domain, hash)?;
        Ok(DeviceSignature(self.key.sign(&buf[..len]).to_bytes()))
    }
}

impl std::fmt::Debug for DeviceKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceKeypair").field("public", &self.public).finish_non_exhaustive()
    }
}

/// Device public key (Ed25519).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DevicePublicKey {
    bytes: [u8; ED25519_PUBLIC_LEN],
    key: EdVerifyingKey,
}

impl DevicePublicKey {
    /// Parse from 32 bytes. Rejects invalid and weak (small-order) keys.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let bytes: [u8; 32] = bytes.try_into().map_err(|_| Error::Malformed)?;
        let key = EdVerifyingKey::from_bytes(&bytes).map_err(|_| Error::Malformed)?;
        if key.is_weak() {
            return Err(Error::Malformed);
        }
        Ok(Self { bytes, key })
    }

    /// Byte form.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ED25519_PUBLIC_LEN] {
        &self.bytes
    }

    /// Verify a device signature over `domain || hash`.
    pub fn verify(&self, domain: &str, hash: &Hash, sig: &DeviceSignature) -> Result<(), Error> {
        let (buf, len) = message(domain, hash)?;
        self.key
            .verify_strict(&buf[..len], &ed25519_dalek::Signature::from_bytes(&sig.0))
            .map_err(|_| Error::BadSignature)
    }
}

impl std::fmt::Debug for DevicePublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DevicePublicKey({})", hex8(&self.bytes))
    }
}

/// Device signature (Ed25519, 64 bytes).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DeviceSignature(pub [u8; ED25519_SIGNATURE_LEN]);

impl DeviceSignature {
    /// Parse from bytes (length check only).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self(bytes.try_into().map_err(|_| Error::Malformed)?))
    }
}

impl std::fmt::Debug for DeviceSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DeviceSignature({})", hex8(&self.0))
    }
}

fn hex8(b: &[u8]) -> String {
    b.iter().take(8).map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: &str = "web4-test-v1";

    #[test]
    fn blake3_known_answer() {
        // BLAKE3("") from the reference test vectors.
        assert_eq!(
            hash(b"").iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(hash(b"abcdef"), hash_parts(&[b"abc", b"", b"def"]));
    }

    #[test]
    fn hybrid_round_trip() {
        let kp = HybridKeypair::generate().unwrap();
        let h = hash(b"hello");
        let sig = kp.sign(D, &h).unwrap();
        kp.public().verify(D, &h, &sig).unwrap();

        // Public key and signature survive a byte round trip.
        let pk = HybridPublicKey::from_bytes(kp.public().as_bytes()).unwrap();
        let sig2 = HybridSignature::from_bytes(sig.as_bytes()).unwrap();
        pk.verify(D, &h, &sig2).unwrap();

        // Secret survives a round trip and produces the same public key.
        let kp2 = HybridKeypair::from_secret_bytes(&kp.secret_bytes());
        assert_eq!(kp.public(), kp2.public());
    }

    #[test]
    fn hybrid_signing_is_hedged_unless_asked() {
        let secret = HybridKeypair::generate().unwrap().secret_bytes();
        let h = hash(b"same message");
        let hedged = HybridKeypair::from_secret_bytes(&secret);
        let (a, b) = (hedged.sign(D, &h).unwrap(), hedged.sign(D, &h).unwrap());
        assert_ne!(a, b, "hedged ML-DSA signatures must differ");
        hedged.public().verify(D, &h, &a).unwrap();
        hedged.public().verify(D, &h, &b).unwrap();

        let det = HybridKeypair::from_secret_bytes(&secret).deterministic_for_test_vectors();
        assert_eq!(det.sign(D, &h).unwrap(), det.sign(D, &h).unwrap());
        hedged.public().verify(D, &h, &det.sign(D, &h).unwrap()).unwrap();
    }

    #[test]
    fn device_round_trip() {
        let kp = DeviceKeypair::generate().unwrap();
        let h = hash(b"hello");
        let sig = kp.sign(D, &h).unwrap();
        kp.public().verify(D, &h, &sig).unwrap();
        let pk = DevicePublicKey::from_bytes(kp.public().as_bytes()).unwrap();
        pk.verify(D, &h, &DeviceSignature::from_bytes(&sig.0).unwrap()).unwrap();
        let kp2 = DeviceKeypair::from_secret_bytes(&kp.secret_bytes());
        assert_eq!(kp.public(), kp2.public());
    }

    #[test]
    fn rejects_wrong_domain() {
        let h = hash(b"x");
        let kp = HybridKeypair::generate().unwrap();
        let sig = kp.sign("web4-devcert-v1", &h).unwrap();
        assert_eq!(kp.public().verify("web4-event-v1", &h, &sig), Err(Error::BadSignature));

        let dk = DeviceKeypair::generate().unwrap();
        let sig = dk.sign("web4-devcert-v1", &h).unwrap();
        assert_eq!(dk.public().verify("web4-event-v1", &h, &sig), Err(Error::BadSignature));
    }

    #[test]
    fn rejects_tampered_hash() {
        let mut h = hash(b"x");
        let kp = HybridKeypair::generate().unwrap();
        let dk = DeviceKeypair::generate().unwrap();
        let hs = kp.sign(D, &h).unwrap();
        let ds = dk.sign(D, &h).unwrap();
        h[0] ^= 1;
        assert_eq!(kp.public().verify(D, &h, &hs), Err(Error::BadSignature));
        assert_eq!(dk.public().verify(D, &h, &ds), Err(Error::BadSignature));
    }

    #[test]
    fn rejects_hybrid_with_only_one_valid_half() {
        let h = hash(b"x");
        let a = HybridKeypair::generate().unwrap();
        let b = HybridKeypair::generate().unwrap();
        let sa = a.sign(D, &h).unwrap();
        let sb = b.sign(D, &h).unwrap();

        // Valid ML-DSA half from A, Ed25519 half from B.
        let mut mixed = *sa.as_bytes();
        mixed[MLDSA_SIGNATURE_LEN..].copy_from_slice(&sb.as_bytes()[MLDSA_SIGNATURE_LEN..]);
        let mixed = HybridSignature::from_bytes(&mixed).unwrap();
        assert_eq!(a.public().verify(D, &h, &mixed), Err(Error::BadSignature));

        // Valid Ed25519 half from A, ML-DSA half from B.
        let mut mixed = *sa.as_bytes();
        mixed[..MLDSA_SIGNATURE_LEN].copy_from_slice(&sb.as_bytes()[..MLDSA_SIGNATURE_LEN]);
        let mixed = HybridSignature::from_bytes(&mixed).unwrap();
        assert_eq!(a.public().verify(D, &h, &mixed), Err(Error::BadSignature));

        // A single flipped bit in either half.
        for i in [0, MLDSA_SIGNATURE_LEN - 1, MLDSA_SIGNATURE_LEN, HYBRID_SIGNATURE_LEN - 1] {
            let mut bad = *sa.as_bytes();
            bad[i] ^= 0x01;
            let bad = HybridSignature::from_bytes(&bad).unwrap();
            assert!(a.public().verify(D, &h, &bad).is_err(), "flip at {i} accepted");
        }
    }

    #[test]
    fn rejects_malformed_inputs() {
        assert_eq!(HybridSignature::from_bytes(&[0; 10]), Err(Error::Malformed));
        assert!(HybridPublicKey::from_bytes(&[0; 10]).is_err());
        assert!(DevicePublicKey::from_bytes(&[0; 31]).is_err());
        // The identity point is a weak (small-order) Ed25519 key.
        let mut ident = [0u8; 32];
        ident[0] = 1;
        assert_eq!(DevicePublicKey::from_bytes(&ident), Err(Error::Malformed));
        assert_eq!(DeviceSignature::from_bytes(&[0; 63]), Err(Error::Malformed));
    }

    #[test]
    fn rejects_bad_domains() {
        let kp = DeviceKeypair::generate().unwrap();
        let h = hash(b"x");
        assert_eq!(kp.sign("", &h), Err(Error::BadDomain));
        assert_eq!(kp.sign("has space", &h), Err(Error::BadDomain));
        assert_eq!(kp.sign(&"a".repeat(MAX_DOMAIN_LEN + 1), &h), Err(Error::BadDomain));
        assert!(kp.sign(&"a".repeat(MAX_DOMAIN_LEN), &h).is_ok());
    }
}
