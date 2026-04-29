use ssh2::{Error as SshError, ErrorCode, Session};
use std::io::{Read, Write};
use std::net::ToSocketAddrs;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone)]
pub struct TunnelConfig {
    pub host: String,
    pub ssh_port: u16,
    pub username: String,
    pub password: String,
    pub local_port: u16,
    pub remote_port: u16,
    pub note: String,
}

pub fn run_tunnel(
    config: TunnelConfig,
    running: Arc<AtomicBool>,
    tx: Sender<String>,
) -> Result<(), String> {
    let bind_addr = SocketAddr::from(([0, 0, 0, 0], config.local_port));
    let listener = TcpListener::bind(bind_addr)
        .map_err(|e| format!("{} bind failed {}: {}", mapping_tag(&config), bind_addr, e))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("{} nonblocking failed: {}", mapping_tag(&config), e))?;

    send_log(
        &tx,
        format!(
            "[INFO] {} listening on {} (all IPv4 interfaces), remote 127.0.0.1:{}",
            mapping_tag(&config),
            bind_addr,
            config.remote_port
        ),
    );

    while running.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((local_stream, addr)) => {
                send_log(
                    &tx,
                    format!("[INFO] {} accepted local {}", mapping_tag(&config), addr),
                );
                let cfg = config.clone();
                let tx_clone = tx.clone();
                thread::spawn(move || handle_connection(local_stream, cfg, tx_clone));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                send_log(
                    &tx,
                    format!("[ERROR] {} listener error: {}", mapping_tag(&config), e),
                );
                thread::sleep(Duration::from_millis(300));
            }
        }
    }

    send_log(
        &tx,
        format!("[INFO] {} listener stopped", mapping_tag(&config)),
    );
    Ok(())
}

/// libssh2 session error codes we treat as possibly transient during setup.
/// Includes BANNER_RECV, TIMEOUT, SOCKET_DISCONNECT, SOCKET_TIMEOUT, SOCKET_RECV
/// (e.g. "Failed getting banner" often maps to SOCKET_RECV).
fn should_retry_ssh_setup(err: &SshError) -> bool {
    if let ErrorCode::Session(c) = err.code() {
        if matches!(c, -2 | -9 | -13 | -30 | -43) {
            return true;
        }
    }
    err.message().to_ascii_lowercase().contains("banner")
}

fn open_ssh_session(cfg: &TunnelConfig, tx: &Sender<String>) -> Option<Session> {
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
    const SESSION_TIMEOUT_MS: u32 = 60_000;
    const SETUP_ROUNDS: u32 = 3;

    let ssh_target = format!("{}:{}", cfg.host, cfg.ssh_port);
    let addrs: Vec<SocketAddr> = match ssh_target.to_socket_addrs() {
        Ok(iter) => iter.collect(),
        Err(e) => {
            send_log(
                tx,
                format!(
                    "[ERROR] {} resolve {} failed: {}",
                    mapping_tag(cfg),
                    ssh_target,
                    e
                ),
            );
            return None;
        }
    };
    if addrs.is_empty() {
        send_log(
            tx,
            format!(
                "[ERROR] {} resolve produced no addresses for {}",
                mapping_tag(cfg),
                ssh_target
            ),
        );
        return None;
    }

    send_log(
        tx,
        format!(
            "[INFO] {} connecting SSH {} ({} address(es))",
            mapping_tag(cfg),
            ssh_target,
            addrs.len()
        ),
    );

    let mut last_setup_err: Option<SshError> = None;

    for round in 1..=SETUP_ROUNDS {
        last_setup_err = None;
        for addr in &addrs {
            let tcp = match TcpStream::connect_timeout(addr, CONNECT_TIMEOUT) {
                Ok(s) => s,
                Err(e) => {
                    send_log(
                        tx,
                        format!(
                            "[WARN] {} SSH TCP {} -> {} failed: {}",
                            mapping_tag(cfg),
                            ssh_target,
                            addr,
                            e
                        ),
                    );
                    continue;
                }
            };

            let mut session = match Session::new() {
                Ok(s) => s,
                Err(e) => {
                    send_log(
                        tx,
                        format!(
                            "[ERROR] {} create SSH session failed: {}",
                            mapping_tag(cfg),
                            e
                        ),
                    );
                    return None;
                }
            };

            session.set_tcp_stream(tcp);
            session.set_timeout(SESSION_TIMEOUT_MS);

            match session.handshake() {
                Ok(()) => {}
                Err(e) => {
                    if !should_retry_ssh_setup(&e) {
                        send_log(
                            tx,
                            format!("[ERROR] {} SSH handshake failed: {}", mapping_tag(cfg), e),
                        );
                        return None;
                    }
                    last_setup_err = Some(e);
                    continue;
                }
            }

            if let Err(e) = session.userauth_password(&cfg.username, &cfg.password) {
                send_log(
                    tx,
                    format!("[ERROR] {} SSH auth failed: {}", mapping_tag(cfg), e),
                );
                return None;
            }
            if !session.authenticated() {
                send_log(
                    tx,
                    format!("[ERROR] {} SSH not authenticated", mapping_tag(cfg)),
                );
                return None;
            }

            return Some(session);
        }

        if round < SETUP_ROUNDS {
            let detail = last_setup_err
                .as_ref()
                .map(|e| format!(": {}", e))
                .unwrap_or_default();
            send_log(
                tx,
                format!(
                    "[WARN] {} SSH setup round {}/{}{}; retrying",
                    mapping_tag(cfg),
                    round,
                    SETUP_ROUNDS,
                    detail
                ),
            );
            thread::sleep(Duration::from_millis(300 * u64::from(round)));
        }
    }

    if let Some(e) = last_setup_err {
        send_log(
            tx,
            format!("[ERROR] {} SSH handshake failed: {}", mapping_tag(cfg), e),
        );
    } else {
        send_log(
            tx,
            format!(
                "[ERROR] {} could not reach {} on any address",
                mapping_tag(cfg),
                ssh_target
            ),
        );
    }
    None
}

fn handle_connection(mut local_stream: TcpStream, cfg: TunnelConfig, tx: Sender<String>) {
    let session = match open_ssh_session(&cfg, &tx) {
        Some(s) => s,
        None => return,
    };

    let mut channel = match session.channel_direct_tcpip("127.0.0.1", cfg.remote_port, None) {
        Ok(c) => c,
        Err(e) => {
            send_log(
                &tx,
                format!(
                    "[ERROR] {} open remote 127.0.0.1:{} failed: {}",
                    mapping_tag(&cfg),
                    cfg.remote_port,
                    e
                ),
            );
            return;
        }
    };

    let _ = local_stream.set_nonblocking(true);
    session.set_blocking(false);

    let mut local_eof = false;
    let mut remote_eof = false;
    let mut up_bytes: u64 = 0;
    let mut down_bytes: u64 = 0;
    let mut last_activity = Instant::now();
    let mut lbuf = [0_u8; 16 * 1024];
    let mut rbuf = [0_u8; 16 * 1024];

    loop {
        let mut progressed = false;

        if !local_eof {
            match local_stream.read(&mut lbuf) {
                Ok(0) => {
                    local_eof = true;
                    let _ = channel.send_eof();
                }
                Ok(n) => {
                    progressed = true;
                    up_bytes += n as u64;
                    if write_all_ssh_nonblocking(&mut channel, &lbuf[..n]).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }

        if !remote_eof {
            match channel.read(&mut rbuf) {
                Ok(0) => {
                    remote_eof = true;
                    let _ = local_stream.shutdown(Shutdown::Write);
                }
                Ok(n) => {
                    progressed = true;
                    down_bytes += n as u64;
                    if write_all_tcp_nonblocking(&mut local_stream, &rbuf[..n]).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }

        if local_eof && remote_eof {
            break;
        }

        if progressed {
            last_activity = Instant::now();
        } else {
            if last_activity.elapsed() > Duration::from_secs(60) {
                send_log(
                    &tx,
                    format!("[WARN] {} relay idle timeout", mapping_tag(&cfg)),
                );
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    send_log(
        &tx,
        format!(
            "[INFO] {} relay finished up={}B down={}B",
            mapping_tag(&cfg),
            up_bytes,
            down_bytes
        ),
    );
    let _ = channel.close();
}

fn write_all_ssh_nonblocking(channel: &mut ssh2::Channel, mut data: &[u8]) -> Result<(), ()> {
    while !data.is_empty() {
        match channel.write(data) {
            Ok(0) => return Err(()),
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(1))
            }
            Err(_) => return Err(()),
        }
    }
    Ok(())
}

fn write_all_tcp_nonblocking(stream: &mut TcpStream, mut data: &[u8]) -> Result<(), ()> {
    while !data.is_empty() {
        match stream.write(data) {
            Ok(0) => return Err(()),
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(1))
            }
            Err(_) => return Err(()),
        }
    }
    Ok(())
}

fn mapping_tag(cfg: &TunnelConfig) -> String {
    if cfg.note.trim().is_empty() {
        format!("{}->{}", cfg.local_port, cfg.remote_port)
    } else {
        format!("{}->{} ({})", cfg.local_port, cfg.remote_port, cfg.note)
    }
}

fn send_log(tx: &Sender<String>, line: String) {
    let _ = tx.send(line);
}
