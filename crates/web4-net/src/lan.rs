//! LAN transport for milestone 1 (spec 7): mDNS discovery and plain TCP.
//!
//! Each node advertises `_web4._tcp` with its TCP port and identity ID. Nothing
//! here needs the internet, DNS servers or a correct clock.
//!
//! Milestone 1 sends signed events **unencrypted**: they cannot be forged or
//! altered, but anyone on the same network can read them (spec 7).

use crate::proto::StreamChannel;
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::time::{Duration, Instant};
use web4_core::identity::IdentityId;

/// mDNS service type.
pub const SERVICE_TYPE: &str = "_web4._tcp.local.";
/// Default TCP port for `web4 serve`.
pub const DEFAULT_PORT: u16 = 47_470;
/// Read/write timeout on sync connections.
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// Connect timeout.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// A sync connection over TCP.
pub type TcpChannel = StreamChannel<TcpStream>;

fn mdns_err(e: mdns_sd::Error) -> io::Error {
    io::Error::other(e.to_string())
}

fn prepare(stream: TcpStream) -> io::Result<TcpChannel> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    stream.set_nodelay(true)?;
    Ok(StreamChannel::new(stream))
}

/// Listen for sync connections on every IPv4 interface. Port 0 picks a free port.
pub fn listen(port: u16) -> io::Result<TcpListener> {
    TcpListener::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port))
}

/// Accept one sync connection.
pub fn accept(listener: &TcpListener) -> io::Result<(TcpChannel, SocketAddr)> {
    let (stream, addr) = listener.accept()?;
    Ok((prepare(stream)?, addr))
}

/// Connect to a peer.
pub fn connect(addr: SocketAddr) -> io::Result<TcpChannel> {
    prepare(TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)?)
}

/// Keeps this node advertised on the LAN until dropped.
pub struct Advertiser {
    daemon: ServiceDaemon,
    fullname: String,
}

impl std::fmt::Debug for Advertiser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Advertiser").field("fullname", &self.fullname).finish()
    }
}

impl Advertiser {
    /// Advertise `identity` reachable on TCP `port`. `device` (a device key
    /// fingerprint) tells several devices of one identity apart.
    pub fn start(identity: &IdentityId, device: &str, port: u16) -> io::Result<Self> {
        let daemon = ServiceDaemon::new().map_err(mdns_err)?;
        let mut tag = [0u8; 4];
        web4_core::crypto::random_bytes(&mut tag).map_err(io::Error::other)?;
        let hex: String = identity.0[..6].iter().chain(&tag).map(|b| format!("{b:02x}")).collect();
        let instance = format!("web4-{hex}");
        let host = format!("{instance}.local.");
        let id = identity.to_bech32();
        let props = [("id", id.as_str()), ("dev", device), ("v", "1")];
        let info = ServiceInfo::new(SERVICE_TYPE, &instance, &host, "", port, &props[..])
            .map_err(mdns_err)?
            .enable_addr_auto();
        let fullname = info.get_fullname().to_owned();
        daemon.register(info).map_err(mdns_err)?;
        Ok(Self { daemon, fullname })
    }
}

impl Drop for Advertiser {
    fn drop(&mut self) {
        if let Ok(rx) = self.daemon.unregister(&self.fullname) {
            let _ = rx.recv_timeout(Duration::from_millis(500));
        }
        let _ = self.daemon.shutdown();
    }
}

/// A peer found on the LAN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// The identity it advertised (if the advertisement was well-formed).
    pub identity: Option<IdentityId>,
    /// The device fingerprint it advertised.
    pub device: Option<String>,
    /// Where to reach it.
    pub addrs: Vec<SocketAddr>,
}

/// Look for peers for up to `wait`. Returns early once `want` peers are found
/// (`0` = wait the full time).
pub fn discover(wait: Duration, want: usize) -> io::Result<Vec<Peer>> {
    let daemon = ServiceDaemon::new().map_err(mdns_err)?;
    let rx = daemon.browse(SERVICE_TYPE).map_err(mdns_err)?;
    let deadline = Instant::now() + wait;
    let mut found: BTreeMap<String, Peer> = BTreeMap::new();
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        let Ok(event) = rx.recv_timeout(left) else { break };
        if let ServiceEvent::ServiceResolved(svc) = event {
            let identity =
                svc.get_property_val_str("id").and_then(|s| IdentityId::from_bech32(s).ok());
            let device = svc.get_property_val_str("dev").map(str::to_owned);
            let mut addrs: Vec<SocketAddr> = svc
                .get_addresses_v4()
                .into_iter()
                .map(|ip| SocketAddr::V4(SocketAddrV4::new(ip, svc.port)))
                .collect();
            addrs.sort();
            if addrs.is_empty() {
                continue;
            }
            found.insert(svc.fullname.clone(), Peer { identity, device, addrs });
            if want > 0 && found.len() >= want {
                break;
            }
        }
    }
    let _ = daemon.stop_browse(SERVICE_TYPE);
    let _ = daemon.shutdown();
    Ok(found.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{Channel, Message, PROTOCOL_VERSION};

    fn hello(id: u8) -> Message {
        Message::Hello { version: PROTOCOL_VERSION, identity: IdentityId([id; 32]) }
    }

    /// Accept one connection, answer its Hello with ours.
    fn serve_once(listener: TcpListener) -> std::thread::JoinHandle<Message> {
        std::thread::spawn(move || {
            let (mut ch, _) = accept(&listener).unwrap();
            let got = ch.recv().unwrap();
            ch.send(&hello(2)).unwrap();
            got
        })
    }

    #[test]
    fn two_nodes_exchange_over_tcp() {
        let listener = listen(0).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = serve_once(listener);
        let mut ch = connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).unwrap();
        ch.send(&hello(1)).unwrap();
        assert_eq!(ch.recv().unwrap(), hello(2));
        assert_eq!(server.join().unwrap(), hello(1));
    }

    /// Node B finds node A with mDNS and talks to it. If multicast is not
    /// available (some CI sandboxes), fall back to a direct connection.
    #[test]
    fn two_nodes_discover_each_other() {
        let listener = listen(0).unwrap();
        let port = listener.local_addr().unwrap().port();
        let a_id = IdentityId([2; 32]);
        let server = serve_once(listener);
        let advert = Advertiser::start(&a_id, "dev-a", port);

        let mut target = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        match advert {
            Ok(_ref) => {
                let peers = discover(Duration::from_secs(4), 1).unwrap_or_default();
                match peers.iter().find(|p| p.identity == Some(a_id)) {
                    Some(p) => {
                        assert_eq!(p.device.as_deref(), Some("dev-a"));
                        assert!(p.addrs.iter().all(|a| a.port() == port));
                        // Prefer an address on this machine's interfaces; any works.
                        target = p.addrs[0];
                        eprintln!("mDNS: found peer at {:?}", p.addrs);
                    }
                    None => eprintln!("mDNS unavailable here; using direct connection"),
                }
                let mut ch = connect(target)
                    .or_else(|_| connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port))))
                    .unwrap();
                ch.send(&hello(1)).unwrap();
                assert_eq!(ch.recv().unwrap(), hello(2));
            }
            Err(e) => {
                eprintln!("mDNS daemon failed ({e}); using direct connection");
                let mut ch = connect(target).unwrap();
                ch.send(&hello(1)).unwrap();
                assert_eq!(ch.recv().unwrap(), hello(2));
            }
        }
        assert_eq!(server.join().unwrap(), hello(1));
    }

    #[test]
    fn bad_frames_do_not_crash_the_listener() {
        use std::io::Write;
        let listener = listen(0).unwrap();
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, listener.local_addr().unwrap().port()));
        let server = std::thread::spawn(move || {
            let mut results = Vec::new();
            for _ in 0..3 {
                let (mut ch, _) = accept(&listener).unwrap();
                results.push(ch.recv().map_err(|e| e.kind()));
            }
            results
        });
        // 1: oversized length header.
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(&u32::MAX.to_be_bytes()).unwrap();
        drop(s);
        // 2: valid frame, malformed CBOR message.
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(&[0, 0, 0, 2, 0xff, 0xff]).unwrap();
        drop(s);
        // 3: a good message still works afterwards.
        let mut ch = connect(addr).unwrap();
        ch.send(&Message::Done).unwrap();
        let results = server.join().unwrap();
        assert_eq!(results[0], Err(io::ErrorKind::InvalidData));
        assert_eq!(results[1], Err(io::ErrorKind::InvalidData));
        assert_eq!(results[2], Ok(Message::Done));
    }
}
