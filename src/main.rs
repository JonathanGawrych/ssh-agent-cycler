use std::collections::HashMap;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

// SSH agent protocol constants
const SSH2_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH2_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH2_AGENTC_SIGN_REQUEST: u8 = 13;

// ── Logging ──────────────────────────────────────────────────────────────

fn timestamp() -> String {
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let secs = dur.as_secs();
    let ms = dur.subsec_millis();

    let z = (secs / 86400) as i64 + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = (z - era * 146097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };

    let time = (secs % 86400) as u32;
    let h = time / 3600;
    let min = (time % 3600) / 60;
    let s = time % 60;

    format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}.{ms:03}Z")
}

fn log(msg: impl std::fmt::Display) {
    eprintln!("{} [cycler] {msg}", timestamp());
}

// ── macOS peer info ──────────────────────────────────────────────────────

#[cfg(target_os = "macos")]
fn get_peer_info(fd: std::os::fd::RawFd) -> Option<(i32, String)> {
    unsafe extern "C" {
        safe fn proc_name(pid: i32, buffer: *mut u8, buffersize: u32) -> i32;
    }

    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    let ret = unsafe {
        libc::getsockopt(fd, 0, 0x002, &raw mut pid as *mut libc::c_void, &mut len)
    };
    if ret != 0 {
        return None;
    }

    let mut buf = [0u8; 256];
    let n = proc_name(pid, buf.as_mut_ptr(), 256);
    let name = if n > 0 {
        String::from_utf8_lossy(&buf[..n as usize]).into_owned()
    } else {
        "unknown".into()
    };
    Some((pid, name))
}

#[cfg(not(target_os = "macos"))]
fn get_peer_info(_fd: std::os::fd::RawFd) -> Option<(i32, String)> {
    None
}

// ── SSH agent protocol helpers ───────────────────────────────────────────

fn read_ssh_string(data: &[u8], offset: usize) -> (&[u8], usize) {
    let len = u32::from_be_bytes(data[offset..offset + 4].try_into().unwrap()) as usize;
    (&data[offset + 4..offset + 4 + len], offset + 4 + len)
}

struct Identity {
    blob: Vec<u8>,
    comment: String,
}

fn parse_identities(data: &[u8]) -> Vec<Identity> {
    let mut pos = 1;
    let nkeys = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    let mut keys = Vec::with_capacity(nkeys);
    for _ in 0..nkeys {
        let (blob, next) = read_ssh_string(data, pos);
        pos = next;
        let (comment, next) = read_ssh_string(data, pos);
        pos = next;
        keys.push(Identity {
            blob: blob.to_vec(),
            comment: String::from_utf8_lossy(comment).into_owned(),
        });
    }
    keys
}

fn build_identities(keys: &[&Identity]) -> Vec<u8> {
    let mut msg = vec![SSH2_AGENT_IDENTITIES_ANSWER];
    msg.extend_from_slice(&(keys.len() as u32).to_be_bytes());
    for k in keys {
        msg.extend_from_slice(&(k.blob.len() as u32).to_be_bytes());
        msg.extend_from_slice(&k.blob);
        let c = k.comment.as_bytes();
        msg.extend_from_slice(&(c.len() as u32).to_be_bytes());
        msg.extend_from_slice(c);
    }
    msg
}

async fn read_message(stream: &mut UnixStream) -> std::io::Result<Vec<u8>> {
    let len = stream.read_u32().await? as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn write_message(stream: &mut UnixStream, msg: &[u8]) -> std::io::Result<()> {
    stream.write_u32(msg.len() as u32).await?;
    stream.write_all(msg).await?;
    stream.flush().await?;
    Ok(())
}

// ── History ──────────────────────────────────────────────────────────────

#[derive(serde::Serialize, serde::Deserialize, Clone)]
struct KeyStats {
    count: u64,
    last: u64,
}

/// program_name -> key_comment -> stats
type History = HashMap<String, HashMap<String, KeyStats>>;

struct State {
    history: History,
    offsets: HashMap<String, usize>,
    history_path: String,
}

impl State {
    fn load(path: &str) -> Self {
        let history: History = std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        let n: usize = history.values().map(|h| h.len()).sum();
        if n > 0 {
            log(format!("Loaded history: {n} entries from {path}"));
        }
        State {
            history,
            offsets: HashMap::new(),
            history_path: path.to_string(),
        }
    }

    fn save(&self) {
        if let Ok(json) = serde_json::to_string_pretty(&self.history) {
            let _ = std::fs::write(&self.history_path, &json);
            // Best-effort chmod 600
            let _ = std::fs::set_permissions(
                &self.history_path,
                std::os::unix::fs::PermissionsExt::from_mode(0o600),
            );
        }
    }

    fn record_sign(&mut self, program: &str, key_comment: &str) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let entry = self
            .history
            .entry(program.to_string())
            .or_default()
            .entry(key_comment.to_string())
            .or_insert(KeyStats { count: 0, last: 0 });
        entry.count += 1;
        entry.last = now;
        // Reset cycle so next connection starts from the top
        self.offsets.insert(program.to_string(), 0);
        self.save();
    }
}

// ── Cycler ───────────────────────────────────────────────────────────────

struct Cycler {
    real_sock: String,
    batch_size: usize,
    state: Mutex<State>,
}

impl Cycler {
    /// Returns a batch of keys sorted by use count for this program.
    /// Cycles through the sorted list; offset resets on every successful sign.
    fn next_batch<'a>(&self, program: &str, all_keys: &'a [Identity]) -> Vec<&'a Identity> {
        if all_keys.is_empty() {
            return vec![];
        }
        let count = self.batch_size.min(all_keys.len());
        let mut state = self.state.lock().unwrap();

        // Sort all keys by use count for this program (most used first)
        let prog_history = state.history.get(program);
        let mut indices: Vec<usize> = (0..all_keys.len()).collect();
        indices.sort_by(|&a, &b| {
            let a_count = prog_history
                .and_then(|h| h.get(&all_keys[a].comment))
                .map(|s| s.count)
                .unwrap_or(0);
            let b_count = prog_history
                .and_then(|h| h.get(&all_keys[b].comment))
                .map(|s| s.count)
                .unwrap_or(0);
            b_count.cmp(&a_count)
        });

        // Cycle through the sorted list
        let offset = state.offsets.entry(program.to_string()).or_insert(0);
        if *offset >= indices.len() {
            *offset = 0;
        }
        let start = *offset;
        *offset = (start + count) % indices.len();

        (0..count)
            .map(|i| &all_keys[indices[(start + i) % indices.len()]])
            .collect()
    }

    async fn handle_client(&self, mut client: UnixStream) -> std::io::Result<()> {
        let (pid, program) = get_peer_info(client.as_raw_fd()).unwrap_or((-1, "unknown".into()));
        let peer = if pid >= 0 {
            format!("{program} (pid {pid})")
        } else {
            "unknown".into()
        };

        // Fetch all keys from the real agent
        let mut tmp = UnixStream::connect(&self.real_sock).await?;
        write_message(&mut tmp, &[SSH2_AGENTC_REQUEST_IDENTITIES]).await?;
        let resp = read_message(&mut tmp).await?;
        drop(tmp);

        if resp.first() != Some(&SSH2_AGENT_IDENTITIES_ANSWER) {
            return Ok(());
        }

        let all_keys = parse_identities(&resp);
        let batch = self.next_batch(&program, &all_keys);

        if batch.is_empty() {
            log(format!("Connection from {peer}: no keys available"));
            write_message(&mut client, &build_identities(&[])).await?;
            return Ok(());
        }

        let n_prioritized = {
            let state = self.state.lock().unwrap();
            state
                .history
                .get(&program)
                .map(|h| batch.iter().filter(|k| h.contains_key(&k.comment)).count())
                .unwrap_or(0)
        };
        let names: Vec<&str> = batch.iter().map(|k| k.comment.as_str()).collect();
        log(format!(
            "Connection from {peer}: serving {} of {} keys ({n_prioritized} prioritized) — {names:?}",
            batch.len(),
            all_keys.len()
        ));

        // Persistent connection for sign/other requests
        let mut real = UnixStream::connect(&self.real_sock).await?;

        loop {
            let msg = match read_message(&mut client).await {
                Ok(msg) => msg,
                Err(_) => break,
            };

            match msg[0] {
                SSH2_AGENTC_REQUEST_IDENTITIES => {
                    write_message(&mut client, &build_identities(&batch)).await?;
                }
                SSH2_AGENTC_SIGN_REQUEST => {
                    let (sig_blob, _) = read_ssh_string(&msg, 1);
                    let key_name = all_keys
                        .iter()
                        .find(|k| k.blob == sig_blob)
                        .map(|k| k.comment.as_str())
                        .unwrap_or("unknown key");
                    log(format!("Sign request from {peer}: {key_name}"));
                    self.state.lock().unwrap().record_sign(&program, key_name);
                    write_message(&mut real, &msg).await?;
                    let resp = read_message(&mut real).await?;
                    write_message(&mut client, &resp).await?;
                }
                _ => {
                    write_message(&mut real, &msg).await?;
                    let resp = read_message(&mut real).await?;
                    write_message(&mut client, &resp).await?;
                }
            }
        }

        Ok(())
    }
}

// ── CLI & main ───────────────────────────────────────────────────────────

struct Config {
    real_sock: String,
    proxy_sock: String,
    batch_size: usize,
}

fn parse_args() -> Config {
    let args: Vec<String> = std::env::args().collect();
    let mut real_sock = std::env::var("REAL_SSH_AUTH_SOCK")
        .or_else(|_| std::env::var("SSH_AUTH_SOCK"))
        .unwrap_or_default();
    let mut proxy_sock = std::env::var("HOME")
        .map(|h| format!("{h}/.ssh/agent-cycler.sock"))
        .unwrap_or_else(|_| "/tmp/ssh-agent-cycler.sock".to_string());
    let mut batch_size = 6usize;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--real-sock" => {
                i += 1;
                real_sock = args[i].clone();
            }
            "--proxy-sock" => {
                i += 1;
                proxy_sock = args[i].clone();
            }
            "--batch-size" => {
                i += 1;
                batch_size = args[i].parse().unwrap_or_else(|_| {
                    eprintln!("Error: --batch-size must be a positive integer");
                    std::process::exit(1);
                });
            }
            "-h" | "--help" => {
                println!("ssh-agent-cycler: Proxy SSH agent that cycles through keys in batches");
                println!();
                println!("Options:");
                println!("  --real-sock <path>   Path to real agent (default: $REAL_SSH_AUTH_SOCK or $SSH_AUTH_SOCK)");
                println!("  --proxy-sock <path>  Proxy socket path (default: ~/.ssh/agent-cycler.sock)");
                println!("  --batch-size <n>     Keys per batch (default: 6)");
                std::process::exit(0);
            }
            other => {
                eprintln!("Unknown argument: {other}");
                std::process::exit(1);
            }
        }
        i += 1;
    }

    if real_sock.is_empty() {
        eprintln!("Error: No agent socket found. Set REAL_SSH_AUTH_SOCK or use --real-sock");
        std::process::exit(1);
    }
    if batch_size == 0 {
        eprintln!("Error: --batch-size must be a positive integer");
        std::process::exit(1);
    }

    Config {
        real_sock,
        proxy_sock,
        batch_size,
    }
}

fn history_path(proxy_sock: &str) -> String {
    let p = std::path::Path::new(proxy_sock);
    let dir = p.parent().unwrap_or(std::path::Path::new("/tmp"));
    let stem = p
        .file_stem()
        .unwrap_or(std::ffi::OsStr::new("agent-cycler"));
    dir.join(format!("{}-history.json", stem.to_string_lossy()))
        .to_string_lossy()
        .into_owned()
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let config = parse_args();
    let hist_path = history_path(&config.proxy_sock);

    let _ = std::fs::remove_file(&config.proxy_sock);
    let listener = UnixListener::bind(&config.proxy_sock)?;
    std::fs::set_permissions(
        &config.proxy_sock,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )?;

    log(format!(
        "Proxying {} -> {}",
        config.real_sock, config.proxy_sock
    ));
    log(format!("Batch size: {}", config.batch_size));

    let cycler = Arc::new(Cycler {
        real_sock: config.real_sock,
        batch_size: config.batch_size,
        state: Mutex::new(State::load(&hist_path)),
    });

    let proxy_sock = config.proxy_sock.clone();
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

    loop {
        tokio::select! {
            result = listener.accept() => {
                match result {
                    Ok((client, _)) => {
                        let cycler = cycler.clone();
                        tokio::spawn(async move {
                            if let Err(e) = cycler.handle_client(client).await {
                                if e.kind() != std::io::ErrorKind::UnexpectedEof {
                                    log(format!("Error: {e}"));
                                }
                            }
                        });
                    }
                    Err(e) => log(format!("Accept error: {e}")),
                }
            }
            _ = tokio::signal::ctrl_c() => break,
            _ = sigterm.recv() => break,
        }
    }

    log("Shutting down");
    let _ = std::fs::remove_file(&proxy_sock);
    Ok(())
}
