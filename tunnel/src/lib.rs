//! Pure-Rust CorpLink/feilian WireGuard-over-TCP userspace tunnel.
//! boringtun (WG crypto) + smoltcp (userspace TCP/IP) + corplink TCP transport.
//! Exposes `Tunnel::connect(host_ip, port) -> TunnelStream` (AsyncRead+AsyncWrite).
use anyhow::{bail, Context, Result};
use base64::Engine;
use boringtun::noise::{Tunn, TunnResult};
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{IpAddress, IpCidr, Ipv4Address};
use std::collections::VecDeque;
use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::task::{Context as TaskCtx, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::oneshot;

mod device;
pub mod socks5;
use device::VirtDevice;

/// CorpLink/feilian replaces WireGuard's stock Noise handshake identifier.
const CORPLINK_HANDSHAKE_IDENTIFIER: &[u8] = b"CorpLink v1 vpn@feilian-----------";

/// A TCP connect through the tunnel must finish within this window.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// A DNS lookup through the tunnel must finish within this window.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);
/// A socket with no inbound packets for this long is aborted; must exceed the SOCKS idle timeout.
const SOCKET_TIMEOUT_SECS: u64 = 900;
/// Per-connection queue depth in messages for each direction (backpressure bound).
const APP_QUEUE_MSGS: usize = 8;
/// Max bytes queued inside the event loop waiting to be sent on one socket.
const PENDING_BYTES_LIMIT: usize = 256 * 1024;
/// Outbound WG packet queue (to the transport writer task); full means the transport stalled.
const WG_QUEUE_MSGS: usize = 1024;

#[derive(serde::Deserialize, Clone)]
pub struct WgConf {
    pub address: String,      // e.g. "10.0.0.2/24"
    pub peer_address: String, // e.g. "192.0.2.1:443"
    pub mtu: u32,
    pub private_key: String,  // base64
    pub peer_key: String,     // base64
    pub dns: String,
    pub protocol: i32,        // 1 = tcp
    #[serde(default)]
    pub allowed_ips: Vec<String>,
}

fn b64_32(s: &str) -> Result<[u8; 32]> {
    let v = base64::engine::general_purpose::STANDARD.decode(s.trim())?;
    if v.len() != 32 { bail!("key not 32 bytes"); }
    let mut a = [0u8; 32]; a.copy_from_slice(&v); Ok(a)
}
fn now() -> SmolInstant { SmolInstant::from_micros(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_micros() as i64) }

enum Cmd {
    Connect { dst: (Ipv4Addr, u16), resp: oneshot::Sender<Result<TunnelStream>> },
    Resolve { name: String, resp: oneshot::Sender<Result<Ipv4Addr>> },
}

#[derive(Clone)]
pub struct Tunnel { cmd: mpsc::Sender<Cmd> }

impl Tunnel {
    /// Establish the tunnel from a dumped WgConf and spawn the datapath task.
    pub async fn start(conf: WgConf) -> Result<Tunnel> {
        let (cmd_tx, cmd_rx) = mpsc::channel(64);
        let (ready_tx, ready_rx) = oneshot::channel();
        tokio::spawn(async move {
            if let Err(e) = run_tunnel(conf, cmd_rx, ready_tx).await {
                tracing::error!("tunnel task exited: {e:?}");
            }
        });
        ready_rx.await.context("tunnel task dropped")??;
        Ok(Tunnel { cmd: cmd_tx })
    }

    /// Resolve a hostname to an IPv4 address using the VPN's DNS server, through the tunnel.
    pub async fn resolve(&self, name: &str) -> Result<Ipv4Addr> {
        let (tx, rx) = oneshot::channel();
        self.cmd.send(Cmd::Resolve { name: name.to_string(), resp: tx }).await.map_err(|_| anyhow::anyhow!("tunnel closed"))?;
        match tokio::time::timeout(RESOLVE_TIMEOUT, rx).await {
            Ok(r) => r.context("resolve dropped")?,
            Err(_) => bail!("resolve {name} timed out"),
        }
    }

    /// Convenience: resolve `host` (name or IPv4 literal) then connect to `host:port`.
    pub async fn connect_host(&self, host: &str, port: u16) -> Result<TunnelStream> {
        let ip = match host.parse::<Ipv4Addr>() { Ok(ip) => ip, Err(_) => self.resolve(host).await? };
        self.connect(ip, port).await
    }

    /// Open a TCP connection to `ip:port` through the tunnel.
    pub async fn connect(&self, ip: Ipv4Addr, port: u16) -> Result<TunnelStream> {
        let (tx, rx) = oneshot::channel();
        self.cmd.send(Cmd::Connect { dst: (ip, port), resp: tx }).await.map_err(|_| anyhow::anyhow!("tunnel closed"))?;
        match tokio::time::timeout(CONNECT_TIMEOUT, rx).await {
            Ok(r) => r.context("connect dropped")?,
            Err(_) => bail!("connect {ip}:{port} timed out"),
        }
    }

    /// Resolves when the tunnel event loop has stopped.
    pub async fn closed(&self) {
        self.cmd.closed().await;
    }
}

/// Duplex stream over the tunnel: implements AsyncRead + AsyncWrite.
pub struct TunnelStream {
    read_rx: mpsc::Receiver<Vec<u8>>,
    write_tx: Option<mpsc::Sender<Vec<u8>>>,
    reserve: Option<Pin<Box<dyn Future<Output = Result<mpsc::OwnedPermit<Vec<u8>>, mpsc::error::SendError<()>>> + Send>>>,
    leftover: Vec<u8>,
    eof: bool,
}
impl AsyncRead for TunnelStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        if !self.leftover.is_empty() {
            let n = self.leftover.len().min(buf.remaining());
            buf.put_slice(&self.leftover[..n]);
            self.leftover.drain(..n);
            return Poll::Ready(Ok(()));
        }
        if self.eof { return Poll::Ready(Ok(())); }
        match self.read_rx.poll_recv(cx) {
            Poll::Ready(Some(data)) => {
                let n = data.len().min(buf.remaining());
                buf.put_slice(&data[..n]);
                if n < data.len() { self.leftover = data[n..].to_vec(); }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => { self.eof = true; Poll::Ready(Ok(())) }
            Poll::Pending => Poll::Pending,
        }
    }
}
impl AsyncWrite for TunnelStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_tx.is_none() {
            return Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "write half closed")));
        }
        if self.reserve.is_none() {
            let sent = match self.write_tx.as_ref().unwrap().try_reserve() {
                Ok(permit) => { permit.send(buf.to_vec()); true }
                Err(TrySendError::Closed(())) => {
                    return Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "tunnel closed")));
                }
                Err(TrySendError::Full(())) => false,
            };
            if sent {
                return Poll::Ready(Ok(buf.len()));
            }
            let tx = self.write_tx.as_ref().unwrap().clone();
            self.reserve = Some(Box::pin(tx.reserve_owned()));
        }
        match self.reserve.as_mut().unwrap().as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(permit)) => {
                self.reserve = None;
                permit.send(buf.to_vec());
                Poll::Ready(Ok(buf.len()))
            }
            Poll::Ready(Err(_)) => {
                self.reserve = None;
                Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "tunnel closed")))
            }
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskCtx<'_>) -> Poll<std::io::Result<()>> { Poll::Ready(Ok(())) }
    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut TaskCtx<'_>) -> Poll<std::io::Result<()>> {
        // Dropping the sender lets the event loop see `from_app` closed and send FIN.
        self.write_tx.take();
        self.reserve = None;
        Poll::Ready(Ok(()))
    }
}

// ---- corplink TCP transport framing: u32-le length prefix + payload ----
fn frame(buf: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + buf.len());
    v.extend_from_slice(&(buf.len() as u32).to_le_bytes());
    v.extend_from_slice(buf);
    v
}

struct Conn {
    handle: smoltcp::iface::SocketHandle,
    to_app: Option<mpsc::Sender<Vec<u8>>>,   // event loop -> app (recv data); None = EOF
    from_app: mpsc::Receiver<Vec<u8>>,       // app -> event loop (send data)
    pending: VecDeque<Vec<u8>>,              // app bytes not yet accepted by socket
    pending_bytes: usize,
    resp: Option<oneshot::Sender<Result<TunnelStream>>>, // completed on TCP connect
    stream: Option<TunnelStream>,            // pre-built, handed out on connect
    fin_sent: bool,
}

async fn run_tunnel(conf: WgConf, mut cmd_rx: mpsc::Receiver<Cmd>, ready: oneshot::Sender<Result<()>>) -> Result<()> {
    let priv_k = b64_32(&conf.private_key)?;
    let peer_k = b64_32(&conf.peer_key)?;
    let our_ip: Ipv4Addr = conf.address.split('/').next().unwrap().parse()?;
    let prefix: u8 = conf.address.split('/').nth(1).unwrap_or("32").parse().unwrap_or(32);
    let mtu = conf.mtu as usize;

    let sp = x25519_dalek::StaticSecret::from(priv_k);
    let pp = x25519_dalek::PublicKey::from(peer_k);
    let mut tunn = Tunn::new_with_identifier(
        sp,
        pp,
        None,
        Some(10),
        0,
        None,
        Some(CORPLINK_HANDSHAKE_IDENTIFIER),
    );

    let tcp = TcpStream::connect(&conf.peer_address).await.context("connect wg endpoint")?;
    let (mut rd, mut wr) = tcp.into_split();

    // writer task
    let (net_out_tx, mut net_out_rx) = mpsc::channel::<Vec<u8>>(WG_QUEUE_MSGS);
    let mut wr_task = tokio::spawn(async move {
        while let Some(pkt) = net_out_rx.recv().await {
            if wr.write_all(&frame(&pkt)).await.is_err() { break; }
        }
    });
    // reader task
    let (wg_in_tx, mut wg_in_rx) = mpsc::channel::<Vec<u8>>(1024);
    tokio::spawn(async move {
        loop {
            let mut len = [0u8; 4];
            if rd.read_exact(&mut len).await.is_err() { break; }
            let n = u32::from_le_bytes(len) as usize;
            if n == 0 || n > 65535 { break; }
            let mut b = vec![0u8; n];
            if rd.read_exact(&mut b).await.is_err() { break; }
            if wg_in_tx.send(b).await.is_err() { break; }
        }
    });

    // smoltcp iface
    let mut device = VirtDevice::new(mtu);
    let mut iface = Interface::new(Config::new(smoltcp::wire::HardwareAddress::Ip), &mut device, now());
    iface.update_ip_addrs(|addrs| { let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(Ipv4Address::from(our_ip)), prefix)); });
    // default route so smoltcp emits packets for arbitrary destinations (gateway irrelevant for Ip medium)
    iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(our_ip.octets()[0], our_ip.octets()[1], our_ip.octets()[2], 1)).ok();

    let mut sockets = SocketSet::new(Vec::new());
    let dns_ip: Ipv4Addr = conf.dns.parse().unwrap_or(Ipv4Addr::new(1,1,1,1));
    let dns_handle = {
        let rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 8], vec![0u8; 8*1024]);
        let tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 8], vec![0u8; 8*1024]);
        let mut sock = udp::Socket::new(rx, tx);
        sock.bind(40000u16).ok();
        sockets.add(sock)
    };
    let mut pending_dns: Vec<(u16, oneshot::Sender<Result<Ipv4Addr>>)> = Vec::new();
    let mut dns_id: u16 = 1;
    let mut conns: Vec<Conn> = Vec::new();
    let mut buf = vec![0u8; 65535];
    let mut next_port: u16 = 0;

    // kick handshake
    if let TunnResult::WriteToNetwork(p) = tunn.encapsulate(&[], &mut buf) { send_wg(&net_out_tx, p)?; }
    let _ = ready.send(Ok(()));

    let mut tick = tokio::time::interval(std::time::Duration::from_millis(5));
    loop {
        tokio::select! {
            pkt = wg_in_rx.recv() => {
                match pkt {
                    Some(pkt) => decap_all(&mut tunn, &pkt, &mut device, &net_out_tx)?,
                    None => bail!("wg transport closed"),
                }
            }
            _ = &mut wr_task => bail!("wg transport writer stopped"),
            _ = tick.tick() => {}
            Some(cmd) = cmd_rx.recv() => {
                match cmd {
                    Cmd::Resolve { name, resp } => {
                        dns_id = dns_id.wrapping_add(1);
                        let q = build_dns_query(&name, dns_id);
                        let sock = sockets.get_mut::<udp::Socket>(dns_handle);
                        match sock.send_slice(&q, (IpAddress::Ipv4(Ipv4Address::from(dns_ip)), 53)) {
                            Ok(()) => pending_dns.push((dns_id, resp)),
                            Err(e) => { let _ = resp.send(Err(anyhow::anyhow!("dns send: {e}"))); }
                        }
                    }
                    Cmd::Connect { dst, resp } => {
                        let sock = tcp::Socket::new(
                            tcp::SocketBuffer::new(vec![0u8; 128 * 1024]),
                            tcp::SocketBuffer::new(vec![0u8; 128 * 1024]),
                        );
                        next_port = next_port.wrapping_add(1);
                        let local_port = 20000u16.wrapping_add(next_port % 40000);
                        let handle = sockets.add(sock);
                        let remote = (IpAddress::Ipv4(Ipv4Address::from(dst.0)), dst.1);
                        let s = sockets.get_mut::<tcp::Socket>(handle);
                        // Fallback for sockets whose peer goes silent (CONNECT/FIN retransmits).
                        s.set_timeout(Some(smoltcp::time::Duration::from_secs(SOCKET_TIMEOUT_SECS)));
                        match s.connect(iface.context(), remote, local_port) {
                            Ok(()) => {
                                let (to_app, read_rx) = mpsc::channel::<Vec<u8>>(APP_QUEUE_MSGS);
                                let (write_tx, from_app) = mpsc::channel::<Vec<u8>>(APP_QUEUE_MSGS);
                                let stream = TunnelStream { read_rx, write_tx: Some(write_tx), reserve: None, leftover: Vec::new(), eof: false };
                                conns.push(Conn {
                                    handle, to_app: Some(to_app), from_app,
                                    pending: VecDeque::new(), pending_bytes: 0,
                                    resp: Some(resp), stream: Some(stream), fin_sent: false,
                                });
                            }
                            Err(e) => { let _ = resp.send(Err(anyhow::anyhow!("smoltcp connect: {e}"))); sockets.remove(handle); }
                        }
                    }
                }
            }
        }

        // update timers (keepalive / rehandshake)
        loop {
            match tunn.update_timers(&mut buf) {
                TunnResult::WriteToNetwork(p) => { send_wg(&net_out_tx, p)?; }
                _ => break,
            }
        }
        // drive smoltcp
        let _ = iface.poll(now(), &mut device, &mut sockets);
        {
            let sock = sockets.get_mut::<udp::Socket>(dns_handle);
            while let Ok((data, _meta)) = sock.recv() {
                if let Some((id, ip)) = parse_dns_a(data) {
                    if let Some(pos) = pending_dns.iter().position(|(pid, _)| *pid == id) {
                        let (_, resp) = pending_dns.remove(pos);
                        let _ = resp.send(ip.ok_or_else(|| anyhow::anyhow!("no A record")));
                    }
                }
            }
        }
        pending_dns.retain(|(_, resp)| !resp.is_closed());
        pump(&mut sockets, &mut conns);
        // encapsulate outgoing IP packets
        while let Some(ip) = device.tx.pop_front() {
            if let TunnResult::WriteToNetwork(p) = tunn.encapsulate(&ip, &mut buf) { send_wg(&net_out_tx, p)?; }
        }
    }
}


fn build_dns_query(name: &str, id: u16) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in name.split('.') { q.push(label.len() as u8); q.extend_from_slice(label.as_bytes()); }
    q.push(0);
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q
}
fn parse_dns_a(resp: &[u8]) -> Option<(u16, Option<Ipv4Addr>)> {
    if resp.len() < 12 { return None; }
    let id = u16::from_be_bytes([resp[0], resp[1]]);
    let qd = u16::from_be_bytes([resp[4], resp[5]]);
    let an = u16::from_be_bytes([resp[6], resp[7]]);
    let mut i = 12;
    for _ in 0..qd { while i < resp.len() && resp[i] != 0 { i += 1 + resp[i] as usize; } i += 1 + 4; }
    for _ in 0..an {
        if i + 12 > resp.len() { return Some((id, None)); }
        if resp[i] & 0xc0 == 0xc0 { i += 2; } else { while i < resp.len() && resp[i] != 0 { i += 1 + resp[i] as usize; } i += 1; }
        let rtype = u16::from_be_bytes([resp[i], resp[i + 1]]);
        let rdlen = u16::from_be_bytes([resp[i + 8], resp[i + 9]]) as usize;
        i += 10;
        if rtype == 1 && rdlen == 4 && i + 4 <= resp.len() {
            return Some((id, Some(Ipv4Addr::new(resp[i], resp[i+1], resp[i+2], resp[i+3]))));
        }
        i += rdlen;
    }
    Some((id, None))
}

/// Hand one packet to the transport writer; a full queue means the WG TCP link stalled.
fn send_wg(net_out: &mpsc::Sender<Vec<u8>>, pkt: &[u8]) -> Result<()> {
    if net_out.try_send(pkt.to_vec()).is_err() {
        bail!("wg transport queue full or closed");
    }
    Ok(())
}

// boringtun decapsulate loop
fn decap_all(tunn: &mut Tunn, pkt: &[u8], device: &mut VirtDevice, net_out: &mpsc::Sender<Vec<u8>>) -> Result<()> {
    let mut scratch = vec![0u8; 65535];
    let mut input: Vec<u8> = pkt.to_vec();
    loop {
        let r = tunn.decapsulate(None, &input, &mut scratch);
        match r {
            TunnResult::WriteToNetwork(p) => { send_wg(net_out, p)?; input = Vec::new(); }
            TunnResult::WriteToTunnelV4(ip, _) => { device.rx.push_back(ip.to_vec()); input = Vec::new(); }
            TunnResult::WriteToTunnelV6(ip, _) => { device.rx.push_back(ip.to_vec()); input = Vec::new(); }
            TunnResult::Done => break,
            TunnResult::Err(_) => break,
        }
    }
    Ok(())
}

// move data between smoltcp sockets and app channels; complete pending connects
fn pump(sockets: &mut SocketSet, conns: &mut Vec<Conn>) {
    let mut dead: Vec<smoltcp::iface::SocketHandle> = Vec::new();
    conns.retain_mut(|c| {
        let s = sockets.get_mut::<tcp::Socket>(c.handle);
        // Caller gave up before the connect completed: drop the pending socket.
        if c.resp.as_ref().is_some_and(|r| r.is_closed()) {
            s.abort();
            dead.push(c.handle);
            return false;
        }
        // hand out the stream once the TCP connection is established
        if c.resp.is_some() && s.may_send() {
            if let (Some(resp), Some(stream)) = (c.resp.take(), c.stream.take()) {
                let _ = resp.send(Ok(stream));
            }
        }
        // app -> socket; stop draining when the pending queue is already large (backpressure)
        while c.pending_bytes < PENDING_BYTES_LIMIT {
            match c.from_app.try_recv() {
                Ok(data) => { c.pending_bytes += data.len(); c.pending.push_back(data); }
                Err(_) => break,
            }
        }
        while let Some(front) = c.pending.front_mut() {
            if !s.can_send() { break; }
            match s.send_slice(front) {
                Ok(n) if n == front.len() => { c.pending_bytes -= n; c.pending.pop_front(); }
                Ok(n) if n > 0 => { front.drain(..n); c.pending_bytes -= n; break; }
                _ => break,
            }
        }
        // if app closed its write end and everything flushed, send FIN
        if !c.fin_sent && c.pending.is_empty() && c.from_app.is_closed() && c.from_app.is_empty() && c.resp.is_none() {
            s.close();
            c.fin_sent = true;
        }
        // socket -> app; leave data in smoltcp rx buffer when the app is slow (backpressure)
        if let Some(to_app) = c.to_app.as_ref() {
            while to_app.capacity() > 0 && s.can_recv() {
                let mut tmp = vec![0u8; 32 * 1024];
                match s.recv_slice(&mut tmp) {
                    Ok(n) if n > 0 => { tmp.truncate(n); if to_app.try_send(tmp).is_err() { break; } }
                    _ => break,
                }
            }
        }
        // Peer sent FIN and all buffered data was handed off: signal EOF to the app.
        if c.to_app.is_some() && c.resp.is_none() && !s.may_recv() {
            c.to_app = None;
        }
        if matches!(s.state(), tcp::State::Closed) {
            dead.push(c.handle);
            false
        } else {
            true
        }
    });
    for h in dead { sockets.remove(h); }
}
