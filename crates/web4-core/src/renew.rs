//! Automatic certificate renewal (spec 3.7 and 6.1).
//!
//! A linked device proves it still holds its key by signing a [`RenewRequest`]; the
//! primary device answers with a new certificate if [`answer`] finds nothing wrong.
//! Both travel inside a normal sync.
//!
//! The device signature covers `"web4-renew-v1" || BLAKE3(request)`, where `request`
//! is the CBOR array `[identity (bytes 32), device key (bytes 32), time (uint)]`.

use crate::identity::{DEFAULT_CERT_VALIDITY, DeviceCert, IdentityId};
use crate::store::{Inserted, Store};
use crate::{Error, cbor};
use web4_crypto::{DeviceKeypair, DevicePublicKey, DeviceSignature, Hash, HybridKeypair, hash};

/// Signature domain for renewal requests.
pub const DOMAIN_RENEW: &str = "web4-renew-v1";
/// A certificate is renewed once it has less than this left: 7 days.
pub const RENEW_BEFORE: u64 = 7 * 24 * 60 * 60;
/// Largest accepted difference between the request's time and our clock: 1 day.
pub const MAX_CLOCK_DIFFERENCE: u64 = 24 * 60 * 60;
/// A new certificate for *another* device starts this long ago, so that it works
/// right away even if that device's clock is somewhat behind.
pub const CLOCK_SLACK: u64 = 3600;

/// A linked device asking its primary device for a new certificate.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RenewRequest {
    /// The device asking.
    pub device: DevicePublicKey,
    /// When it asked (Unix seconds).
    pub time: u64,
    /// Its signature.
    pub signature: DeviceSignature,
}

impl RenewRequest {
    /// Ask for a new certificate from `identity`.
    pub fn create(identity: &IdentityId, device: &DeviceKeypair, time: u64) -> Result<Self, Error> {
        let public = *device.public();
        let signature = device.sign(DOMAIN_RENEW, &digest(identity, &public, time))?;
        Ok(Self { device: public, time, signature })
    }

    /// Check that the device signed this request, and for this `identity`.
    pub fn verify(&self, identity: &IdentityId) -> Result<(), Error> {
        let digest = digest(identity, &self.device, self.time);
        Ok(self.device.verify(DOMAIN_RENEW, &digest, &self.signature)?)
    }
}

fn digest(identity: &IdentityId, device: &DevicePublicKey, time: u64) -> Hash {
    let mut out = Vec::with_capacity(80);
    cbor::array(&mut out, 3);
    cbor::bytes(&mut out, &identity.0);
    cbor::bytes(&mut out, device.as_bytes());
    cbor::uint(&mut out, time);
    hash(&out)
}

/// What the primary device decided about a valid request.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Answer {
    /// A new certificate, already stored and noted in the device list.
    Renewed(DeviceCert),
    /// The device already has a good certificate; it may just not have arrived.
    Current(DeviceCert),
}

/// Decide about `request` on the primary device, at time `now`. An error is the
/// reason for refusing.
///
/// Only devices that were approved *on this primary device* are renewed. Knowing a
/// valid certificate is not enough: somebody who stole the identity keys can make
/// one for their own device, and renewing it after a rotation would hand them a
/// certificate under the new keys.
pub fn answer(
    store: &Store,
    identity: &IdentityId,
    identity_keys: &HybridKeypair,
    request: &RenewRequest,
    now: u64,
) -> Result<Answer, Error> {
    request.verify(identity)?;
    if request.time.abs_diff(now) > MAX_CLOCK_DIFFERENCE {
        return Err(Error::Invalid("the two devices' clocks differ by more than a day"));
    }
    let key = request.device.as_bytes();
    let device = store
        .devices(identity)?
        .into_iter()
        .find(|d| d.device == *key)
        .ok_or(Error::Missing("certificate of this device"))?;
    if device.revoked_from.is_some() {
        return Err(Error::Revoked);
    }
    match device.auto_renew {
        Some(true) => {}
        Some(false) => return Err(Error::Invalid("automatic renewal is off for this device")),
        None => return Err(Error::Invalid("this device was not approved here")),
    }
    if store.certs_covering(identity, key, now)?.is_empty() {
        return Err(Error::Invalid("certificate expired; approve the device by hand"));
    }
    let log = store.key_log(identity)?.ok_or(Error::Missing("identity"))?;
    log.current()?; // refuses a compromised identity
    if let Some(cert) = store.fresh_cert(identity, key, now)? {
        return Ok(Answer::Current(cert));
    }
    let from = now.saturating_sub(CLOCK_SLACK);
    let cert = DeviceCert::issue(
        identity_keys,
        &log,
        &request.device,
        &device.name,
        from,
        DEFAULT_CERT_VALIDITY,
    )?;
    store.transaction(|| {
        if store.insert_cert(&cert.encode())? == Inserted::New {
            store.note_auto_renewal(key, now)?;
        }
        Ok(())
    })?;
    Ok(Answer::Renewed(cert))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Inception;
    use crate::keylog::{KeyLog, Rotation};
    use crate::revocation::Revocation;

    const T0: u64 = 1_800_000_000;
    const DAY: u64 = 24 * 60 * 60;

    struct Primary {
        store: Store,
        id: IdentityId,
        keys: HybridKeypair,
        next: HybridKeypair,
        phone: DeviceKeypair,
    }

    impl Primary {
        /// With a phone approved at T0.
        fn new() -> Self {
            let keys = HybridKeypair::generate().unwrap();
            let next = HybridKeypair::generate().unwrap();
            let inc = Inception::create(&keys, next.public()).unwrap();
            let store = Store::open_in_memory().unwrap();
            store.insert_inception(&inc.encode()).unwrap();
            let phone = DeviceKeypair::generate().unwrap();
            let me = Self { store, id: inc.id(), keys, next, phone };
            me.certify(&me.keys, &me.log(), &me.phone, T0);
            me.store.approve_device(me.phone.public().as_bytes()).unwrap();
            me
        }

        fn log(&self) -> KeyLog {
            self.store.key_log(&self.id).unwrap().unwrap()
        }

        fn certify(&self, keys: &HybridKeypair, log: &KeyLog, dev: &DeviceKeypair, from: u64) {
            let cert =
                DeviceCert::issue(keys, log, dev.public(), "phone", from, DEFAULT_CERT_VALIDITY);
            self.store.insert_cert(&cert.unwrap().encode()).unwrap();
        }

        fn ask(&self, dev: &DeviceKeypair, now: u64) -> Result<Answer, Error> {
            let request = RenewRequest::create(&self.id, dev, now).unwrap();
            answer(&self.store, &self.id, &self.keys, &request, now)
        }

        fn rotate(&mut self, at: u64) {
            let after = HybridKeypair::generate().unwrap();
            let r = Rotation::create(&self.log(), &self.next, after.public(), at).unwrap();
            self.store.insert_rotation(&r.encode()).unwrap();
            self.keys = std::mem::replace(&mut self.next, after);
        }
    }

    #[test]
    fn renews_once_when_under_7_days_are_left() {
        let p = Primary::new();
        let key = *p.phone.public().as_bytes();
        assert!(!p.store.needs_renewal(&p.id, &key, T0 + 7 * DAY).unwrap());
        assert!(matches!(p.ask(&p.phone, T0 + 7 * DAY), Ok(Answer::Current(_))));
        assert_eq!(p.store.devices(&p.id).unwrap()[0].last_auto_renewal, None);

        let t = T0 + 8 * DAY;
        assert!(p.store.needs_renewal(&p.id, &key, t).unwrap());
        let Ok(Answer::Renewed(cert)) = p.ask(&p.phone, t) else { panic!("not renewed") };
        assert_eq!((cert.name.as_str(), cert.valid_from), ("phone", t - CLOCK_SLACK));
        cert.verify(&p.log()).unwrap();
        assert!(!p.store.needs_renewal(&p.id, &key, t).unwrap());
        assert_eq!(p.store.devices(&p.id).unwrap()[0].last_auto_renewal, Some(t));
        // Asking again, or replaying the request, makes no further certificate.
        assert_eq!(p.ask(&p.phone, t + 60), Ok(Answer::Current(cert)));
    }

    #[test]
    fn renews_after_a_rotation() {
        let mut p = Primary::new();
        p.rotate(T0 + DAY);
        let key = *p.phone.public().as_bytes();
        assert!(p.store.needs_renewal(&p.id, &key, T0 + DAY).unwrap());
        let Ok(Answer::Renewed(cert)) = p.ask(&p.phone, T0 + DAY) else { panic!("not renewed") };
        assert_eq!(cert.key_event_id, *p.log().current().unwrap().id);
        assert!(!p.store.needs_renewal(&p.id, &key, T0 + DAY).unwrap());
    }

    #[test]
    fn refuses_revoked_expired_and_switched_off_devices() {
        let t = T0 + 8 * DAY;
        let p = Primary::new();
        let key = *p.phone.public().as_bytes();
        let expired = p.ask(&p.phone, T0 + DEFAULT_CERT_VALIDITY);
        assert!(matches!(expired, Err(Error::Invalid(e)) if e.contains("expired")));
        assert!(!p.store.needs_renewal(&p.id, &key, T0 + DEFAULT_CERT_VALIDITY).unwrap());

        p.store.set_auto_renew(&key, false).unwrap();
        assert!(matches!(p.ask(&p.phone, t), Err(Error::Invalid(e)) if e.contains("off")));
        // Approving it again by hand does not switch it back on.
        p.store.approve_device(&key).unwrap();
        assert!(p.ask(&p.phone, t).is_err());
        p.store.set_auto_renew(&key, true).unwrap();

        // A revocation counts even if it only starts later.
        let phone = p.phone.public();
        let rev = Revocation::create(&p.keys, &p.log(), t, phone, t + DAY, "lost").unwrap();
        p.store.insert_revocation(&rev.encode()).unwrap();
        assert_eq!(p.ask(&p.phone, t), Err(Error::Revoked));
        assert!(!p.store.needs_renewal(&p.id, &key, t).unwrap());
        assert_eq!(p.store.newest_cert_wires(&p.id).unwrap().len(), 1, "nothing was issued");
    }

    #[test]
    fn refuses_bad_requests() {
        let p = Primary::new();
        let t = T0 + 8 * DAY;
        let good = RenewRequest::create(&p.id, &p.phone, t).unwrap();
        let ask = |r: &RenewRequest, now| answer(&p.store, &p.id, &p.keys, r, now);
        // A clock more than a day off, either way.
        assert!(ask(&good, t + DAY + 1).is_err());
        assert!(ask(&good, t - DAY - 1).is_err());
        // Changed time, another device's key, another identity.
        assert!(matches!(
            ask(&RenewRequest { time: t + 1, ..good.clone() }, t),
            Err(Error::Crypto(_))
        ));
        let other = DeviceKeypair::generate().unwrap();
        let swapped = RenewRequest { device: *other.public(), ..good.clone() };
        assert!(matches!(ask(&swapped, t), Err(Error::Crypto(_))));
        let elsewhere = RenewRequest::create(&IdentityId([1; 32]), &p.phone, t).unwrap();
        assert!(matches!(ask(&elsewhere, t), Err(Error::Crypto(_))));
        // A device nobody certified.
        assert!(matches!(p.ask(&other, t), Err(Error::Missing(_))));
        assert!(matches!(ask(&good, t), Ok(Answer::Renewed(_))));
    }

    /// Stolen identity keys must not turn into a certificate under the new keys.
    #[test]
    fn a_thiefs_device_is_not_carried_over_a_rotation() {
        let mut p = Primary::new();
        let (old_keys, old_log) =
            (HybridKeypair::from_secret_bytes(&p.keys.secret_bytes()), p.log());
        p.rotate(T0 + DAY);
        // Backdated to before the rotation, so the certificate itself counts.
        let thief = DeviceKeypair::generate().unwrap();
        p.certify(&old_keys, &old_log, &thief, T0 + DAY - 1);
        let refused = p.ask(&thief, T0 + 2 * DAY);
        assert!(matches!(refused, Err(Error::Invalid(e)) if e.contains("not approved")));
        assert!(matches!(p.ask(&p.phone, T0 + 2 * DAY), Ok(Answer::Renewed(_))));
    }
}
