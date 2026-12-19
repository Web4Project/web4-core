//! Sync messages and framing (spec 7).
//!
//! Every frame is a 4-byte big-endian length followed by one CBOR message. Frames
//! larger than [`MAX_FRAME`] are refused before anything is allocated.
//!
//! Messages are CBOR arrays whose first item is the message type:
//!
//! | Type | Message | Items |
//! |---|---|---|
//! | 0 | `Hello` | protocol version (uint), identity ID (bytes 32) |
//! | 1 | `Heads` | array of `[device key (bytes 32), seq (uint), event id (bytes 32)]` |
//! | 2 | `Records` | arrays of wire forms (bytes): inceptions, rotations, device certificates, device revocations |
//! | 3 | `Events` | array of event wire forms (bytes) |
//! | 4 | `Done` | — |
//! | 5 | `Renew` | device key (bytes 32), time (uint), device signature (bytes 64) |

use std::io::{self, Read, Write};
use web4_core::cbor::{self, Value};
use web4_core::crypto::{DevicePublicKey, DeviceSignature, Hash};
use web4_core::identity::IdentityId;
use web4_core::renew::RenewRequest;

/// Largest frame accepted or sent: 1 MiB.
pub const MAX_FRAME: usize = 1024 * 1024;
/// Sync protocol version. Version 2 added key events and revocations to `Records`;
/// version 3 changed their format and added `Renew`.
pub const PROTOCOL_VERSION: u64 = 3;

/// A sync message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// Opening message: who is talking, and which protocol version.
    Hello {
        /// Protocol version.
        version: u64,
        /// The sender's identity.
        identity: IdentityId,
    },
    /// For every device chain held, the highest `seq`.
    /// The id lets peers notice two different events at the same `seq` (a fork).
    Heads(Vec<(Hash, u64, Hash)>),
    /// Identity records (wire forms), in the order they depend on each other.
    Records {
        /// Inception records.
        inceptions: Vec<Vec<u8>>,
        /// Key events after the inception (rotations).
        key_events: Vec<Vec<u8>>,
        /// Device certificates.
        certs: Vec<Vec<u8>>,
        /// Device revocations.
        revocations: Vec<Vec<u8>>,
    },
    /// Event wire forms, in `seq` order per device.
    Events(Vec<Vec<u8>>),
    /// The sender has nothing more to send.
    Done,
    /// A linked device asks its identity's primary device for a new certificate.
    Renew(RenewRequest),
}

fn bad(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn byte_list(v: &Value<'_>) -> Result<Vec<Vec<u8>>, cbor::Error> {
    v.as_array()?.iter().map(|b| b.as_bytes().map(<[u8]>::to_vec)).collect()
}

impl Message {
    /// CBOR encoding (without the length prefix).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let list = |out: &mut Vec<u8>, items: &[Vec<u8>]| {
            cbor::array(out, items.len());
            for i in items {
                cbor::bytes(out, i);
            }
        };
        match self {
            Message::Hello { version, identity } => {
                cbor::array(&mut out, 3);
                cbor::uint(&mut out, 0);
                cbor::uint(&mut out, *version);
                cbor::bytes(&mut out, &identity.0);
            }
            Message::Heads(heads) => {
                cbor::array(&mut out, 2);
                cbor::uint(&mut out, 1);
                cbor::array(&mut out, heads.len());
                for (device, seq, id) in heads {
                    cbor::array(&mut out, 3);
                    cbor::bytes(&mut out, device);
                    cbor::uint(&mut out, *seq);
                    cbor::bytes(&mut out, id);
                }
            }
            Message::Records { inceptions, key_events, certs, revocations } => {
                cbor::array(&mut out, 5);
                cbor::uint(&mut out, 2);
                list(&mut out, inceptions);
                list(&mut out, key_events);
                list(&mut out, certs);
                list(&mut out, revocations);
            }
            Message::Events(events) => {
                cbor::array(&mut out, 2);
                cbor::uint(&mut out, 3);
                list(&mut out, events);
            }
            Message::Done => {
                cbor::array(&mut out, 1);
                cbor::uint(&mut out, 4);
            }
            Message::Renew(r) => {
                cbor::array(&mut out, 4);
                cbor::uint(&mut out, 5);
                cbor::bytes(&mut out, r.device.as_bytes());
                cbor::uint(&mut out, r.time);
                cbor::bytes(&mut out, &r.signature.0);
            }
        }
        out
    }

    /// Parse a message (strict canonical CBOR).
    pub fn decode(bytes: &[u8]) -> Result<Self, cbor::Error> {
        let v = cbor::decode(bytes)?;
        let items = v.as_array()?;
        let ty = items.first().ok_or(cbor::Error::Shape)?.as_uint()?;
        let need = |n: usize| if items.len() == n { Ok(()) } else { Err(cbor::Error::Shape) };
        Ok(match ty {
            0 => {
                need(3)?;
                Message::Hello {
                    version: items[1].as_uint()?,
                    identity: IdentityId(items[2].as_fixed()?),
                }
            }
            1 => {
                need(2)?;
                let heads = items[1]
                    .as_array()?
                    .iter()
                    .map(|h| {
                        let h = h.array_of(3)?;
                        Ok((h[0].as_fixed()?, h[1].as_uint()?, h[2].as_fixed()?))
                    })
                    .collect::<Result<_, cbor::Error>>()?;
                Message::Heads(heads)
            }
            2 => {
                need(5)?;
                Message::Records {
                    inceptions: byte_list(&items[1])?,
                    key_events: byte_list(&items[2])?,
                    certs: byte_list(&items[3])?,
                    revocations: byte_list(&items[4])?,
                }
            }
            3 => {
                need(2)?;
                Message::Events(byte_list(&items[1])?)
            }
            4 => {
                need(1)?;
                Message::Done
            }
            5 => {
                need(4)?;
                let shape = |_| cbor::Error::Shape;
                Message::Renew(RenewRequest {
                    device: DevicePublicKey::from_bytes(items[1].as_bytes()?).map_err(shape)?,
                    time: items[2].as_uint()?,
                    signature: DeviceSignature::from_bytes(items[3].as_bytes()?).map_err(shape)?,
                })
            }
            _ => return Err(cbor::Error::Shape),
        })
    }
}

/// Write one frame.
pub fn write_frame(w: &mut impl Write, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_FRAME {
        return Err(bad("frame too large"));
    }
    let len = u32::try_from(payload.len()).map_err(|_| bad("frame too large"))?;
    w.write_all(&len.to_be_bytes())?;
    w.write_all(payload)?;
    w.flush()
}

/// Read one frame. Oversized frames are refused without reading their body.
pub fn read_frame(r: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(bad("frame too large"));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

/// Something that carries [`Message`]s both ways.
pub trait Channel {
    /// Send one message.
    fn send(&mut self, msg: &Message) -> io::Result<()>;
    /// Receive one message.
    fn recv(&mut self) -> io::Result<Message>;
}

/// A [`Channel`] over any byte stream (TCP socket, pipe, …).
#[derive(Debug)]
pub struct StreamChannel<S> {
    stream: S,
}

impl<S: Read + Write> StreamChannel<S> {
    /// Wrap a stream.
    pub fn new(stream: S) -> Self {
        Self { stream }
    }

    /// The wrapped stream.
    pub fn get_ref(&self) -> &S {
        &self.stream
    }
}

impl<S: Read + Write> Channel for StreamChannel<S> {
    fn send(&mut self, msg: &Message) -> io::Result<()> {
        write_frame(&mut self.stream, &msg.encode())
    }

    fn recv(&mut self) -> io::Result<Message> {
        let frame = read_frame(&mut self.stream)?;
        Message::decode(&frame).map_err(|_| bad("malformed message"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use web4_core::crypto::DeviceKeypair;

    fn all_messages() -> Vec<Message> {
        let dev = DeviceKeypair::from_secret_bytes(&[9; 32]);
        let renew = RenewRequest::create(&IdentityId([7; 32]), &dev, 1_800_000_000).unwrap();
        vec![
            Message::Hello { version: 1, identity: IdentityId([7; 32]) },
            Message::Heads(vec![]),
            Message::Heads(vec![([1; 32], 0, [3; 32]), ([2; 32], 1_000_000, [4; 32])]),
            Message::Records {
                inceptions: vec![vec![1, 2]],
                key_events: vec![vec![4]],
                certs: vec![vec![], vec![3]],
                revocations: vec![vec![5]],
            },
            Message::Events(vec![vec![0xaa; 300]]),
            Message::Done,
            Message::Renew(renew),
        ]
    }

    #[test]
    fn messages_round_trip_through_frames() {
        let mut buf = Vec::new();
        for m in all_messages() {
            write_frame(&mut buf, &m.encode()).unwrap();
        }
        let mut ch = StreamChannel::new(Cursor::new(buf));
        for m in all_messages() {
            assert_eq!(ch.recv().unwrap(), m);
        }
        assert!(ch.recv().is_err()); // clean EOF
    }

    #[test]
    fn rejects_oversized_frames() {
        // Claimed length over the limit: refused from the header alone.
        let mut data = ((MAX_FRAME + 1) as u32).to_be_bytes().to_vec();
        data.extend_from_slice(&[0; 16]);
        let err = read_frame(&mut Cursor::new(data)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let huge = (u32::MAX).to_be_bytes().to_vec();
        assert!(read_frame(&mut Cursor::new(huge)).is_err());
        // And we never send one.
        assert!(write_frame(&mut Vec::new(), &vec![0; MAX_FRAME + 1]).is_err());
        assert!(write_frame(&mut Vec::new(), &vec![0; MAX_FRAME]).is_ok());
    }

    #[test]
    fn rejects_malformed_messages() {
        let cases: &[&[u8]] = &[
            &[],                                   // empty frame
            &[0x80],                               // empty array
            &[0x81, 0x06],                         // unknown type
            &[0x81, 0x05],                         // Renew without its fields
            &[0x84, 0x05, 0x40, 0x00, 0x40],       // Renew with empty key and signature
            &[0x82, 0x04, 0x00],                   // Done with extra item
            &[0x82, 0x00, 0x01],                   // Hello missing identity
            &[0x82, 0x01, 0x81, 0x00],             // Heads entry not a triple
            &[0x82, 0x01, 0x81, 0x82, 0x40, 0x00], // Heads entry missing the id
            &[0x82, 0x03, 0x81, 0x00],             // Events item not bytes
            &[0x83, 0x02, 0x80, 0x80],             // Records from protocol version 1
            &[0x81, 0x18, 0x04],                   // non-canonical type number
            &[0xa0],                               // map
        ];
        for c in cases {
            let mut framed = Vec::new();
            write_frame(&mut framed, c).unwrap();
            let mut ch = StreamChannel::new(Cursor::new(framed));
            assert!(ch.recv().is_err(), "accepted {c:02x?}");
        }
        // Truncated frame body.
        let mut data = 10u32.to_be_bytes().to_vec();
        data.extend_from_slice(&[0x81, 0x04]);
        assert!(StreamChannel::new(Cursor::new(data)).recv().is_err());
    }
}
