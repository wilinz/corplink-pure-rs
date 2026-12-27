//! Minimal SOCKS5 server that bridges CONNECT requests to the WireGuard tunnel.
use crate::{Tunnel, TunnelStream};
use anyhow::{bail, Result};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Client handshake and upstream connect must both finish within this window.
const SETUP_TIMEOUT: Duration = Duration::from_secs(30);
/// Connections with no traffic in either direction for this long are closed.
const IDLE_TIMEOUT: Duration = Duration::from_secs(600);

/// Serve SOCKS5 on `listen` (e.g. "127.0.0.1:1080"), forwarding through `tun`.
/// No authentication.
pub async fn serve(tun: Tunnel, listen: &str) -> Result<()> {
    serve_auth(tun, listen, None).await
}

/// Serve SOCKS5 with optional username/password authentication (RFC 1929).
pub async fn serve_auth(tun: Tunnel, listen: &str, auth: Option<(String, String)>) -> Result<()> {
    let l = TcpListener::bind(listen).await?;
    tracing::info!("socks5 listening on {listen}");
    serve_on(tun, l, auth).await
}

/// Bind a SOCKS5 listener without serving yet (lets the caller read `local_addr()`,
/// e.g. when binding an ephemeral port with "127.0.0.1:0").
pub async fn bind(listen: &str) -> Result<TcpListener> {
    Ok(TcpListener::bind(listen).await?)
}

/// Serve SOCKS5 on a pre-bound listener with optional auth.
pub async fn serve_on(tun: Tunnel, l: TcpListener, auth: Option<(String, String)>) -> Result<()> {
    let mut accepting_failed = false;
    loop {
        let (cli, _) = match l.accept().await {
            Ok(v) => {
                if accepting_failed {
                    tracing::info!("socks5 accept recovered");
                    accepting_failed = false;
                }
                v
            }
            Err(e) => {
                // Transient errors such as EMFILE/ENFILE/ECONNABORTED must not kill the listener.
                if !accepting_failed {
                    tracing::warn!("socks5 accept failed: {e}; retrying");
                    accepting_failed = true;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let tun = tun.clone();
        let auth = auth.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(cli, tun, auth).await { tracing::debug!("socks5 conn: {e:#}"); }
        });
    }
}

async fn handle(cli: TcpStream, tun: Tunnel, auth: Option<(String, String)>) -> Result<()> {
    let (cli, upstream) = match tokio::time::timeout(SETUP_TIMEOUT, setup(cli, tun, auth)).await {
        Ok(r) => r?,
        Err(_) => {
            tracing::warn!("socks5 setup timed out");
            bail!("socks5 setup timed out");
        }
    };
    relay(cli, upstream).await
}

async fn setup(mut cli: TcpStream, tun: Tunnel, auth: Option<(String, String)>) -> Result<(TcpStream, TunnelStream)> {
    // greeting
    let mut h = [0u8; 2];
    cli.read_exact(&mut h).await?;
    if h[0] != 5 { bail!("not socks5"); }
    let nm = h[1] as usize;
    let mut methods = vec![0u8; nm];
    cli.read_exact(&mut methods).await?;
    if let Some((want_u, want_p)) = &auth {
        // require username/password (method 0x02)
        if !methods.contains(&0x02) { cli.write_all(&[5, 0xff]).await?; bail!("no acceptable auth"); }
        cli.write_all(&[5, 0x02]).await?;
        let mut v = [0u8; 1]; cli.read_exact(&mut v).await?; // version 1
        let mut ul = [0u8; 1]; cli.read_exact(&mut ul).await?;
        let mut u = vec![0u8; ul[0] as usize]; cli.read_exact(&mut u).await?;
        let mut pl = [0u8; 1]; cli.read_exact(&mut pl).await?;
        let mut pw = vec![0u8; pl[0] as usize]; cli.read_exact(&mut pw).await?;
        let ok = u == want_u.as_bytes() && pw == want_p.as_bytes();
        cli.write_all(&[1, if ok { 0 } else { 1 }]).await?;
        if !ok { bail!("bad socks5 credentials"); }
    } else {
        cli.write_all(&[5, 0]).await?; // no auth
    }

    // request
    let mut r = [0u8; 4];
    cli.read_exact(&mut r).await?;
    if r[1] != 1 { cli.write_all(&[5, 7, 0, 1, 0,0,0,0, 0,0]).await?; bail!("only CONNECT"); }
    let (host, is_ip): (String, Option<Ipv4Addr>) = match r[3] {
        1 => { let mut a=[0u8;4]; cli.read_exact(&mut a).await?; let ip=Ipv4Addr::from(a); (ip.to_string(), Some(ip)) }
        3 => { let mut l=[0u8;1]; cli.read_exact(&mut l).await?; let mut d=vec![0u8;l[0] as usize]; cli.read_exact(&mut d).await?; (String::from_utf8_lossy(&d).to_string(), None) }
        _ => { cli.write_all(&[5, 8, 0, 1, 0,0,0,0, 0,0]).await?; bail!("bad atyp"); }
    };
    let mut p = [0u8; 2]; cli.read_exact(&mut p).await?;
    let port = u16::from_be_bytes(p);

    let upstream = match is_ip {
        Some(ip) => tun.connect(ip, port).await,
        None => tun.connect_host(&host, port).await,
    };
    let upstream = match upstream {
        Ok(s) => s,
        Err(e) => { cli.write_all(&[5, 4, 0, 1, 0,0,0,0, 0,0]).await?; return Err(e); }
    };
    cli.write_all(&[5, 0, 0, 1, 0,0,0,0, 0,0]).await?; // success
    Ok((cli, upstream))
}

fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

async fn copy_dir<R, W>(mut r: R, mut w: W, last: Arc<AtomicU64>) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            let _ = w.shutdown().await;
            return Ok(());
        }
        w.write_all(&buf[..n]).await?;
        last.store(now_ms(), Ordering::Relaxed);
    }
}

async fn relay(cli: TcpStream, upstream: TunnelStream) -> Result<()> {
    let (cr, cw) = tokio::io::split(cli);
    let (ur, uw) = tokio::io::split(upstream);
    let last = Arc::new(AtomicU64::new(now_ms()));
    let mut c2u = tokio::spawn(copy_dir(cr, uw, last.clone()));
    let mut u2c = tokio::spawn(copy_dir(ur, cw, last.clone()));
    let mut c_done = false;
    let mut u_done = false;
    let idle_ms = IDLE_TIMEOUT.as_millis() as u64;
    let res: Result<()> = loop {
        if c_done && u_done { break Ok(()); }
        // A blocked write is covered too: the watchdog future stays in the select.
        let elapsed = now_ms().saturating_sub(last.load(Ordering::Relaxed));
        let wait = Duration::from_millis(idle_ms.saturating_sub(elapsed));
        tokio::select! {
            _ = tokio::time::sleep(wait) => {
                if now_ms().saturating_sub(last.load(Ordering::Relaxed)) >= idle_ms { break Err(anyhow::anyhow!("idle timeout")); }
            }
            r = &mut c2u, if !c_done => {
                c_done = true;
                match r {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => break Err(e),
                    Err(e) => break Err(anyhow::anyhow!("copy task failed: {e}")),
                }
            }
            r = &mut u2c, if !u_done => {
                u_done = true;
                match r {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => break Err(e),
                    Err(e) => break Err(anyhow::anyhow!("copy task failed: {e}")),
                }
            }
        }
    };
    if !c_done { c2u.abort(); let _ = c2u.await; }
    if !u_done { u2c.abort(); let _ = u2c.await; }
    res
}
