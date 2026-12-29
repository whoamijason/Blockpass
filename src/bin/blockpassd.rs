use clap::Parser;
use signal_hook::consts::signal::{SIGINT, SIGTERM};
use signal_hook::flag as signal_flag;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use blockpass::guardian::protocol::{read_frame, write_frame, GuardianRequest, GuardianResponse};
use blockpass::guardian::store::GuardianStore;
use blockpass::guardian::{DEFAULT_SOCKET_PATH, DEFAULT_STATE_DIR};
use blockpass::storage::hardening::apply_process_hardening;

#[derive(Debug, Parser)]
#[command(
    name = "blockpassd",
    version,
    about = "Privilege-separated Blockpass Guardian daemon for tamper-proof attempt enforcement"
)]
struct Cli {
    /// Unix socket path (ignored when started via systemd socket activation)
    #[arg(long, default_value = DEFAULT_SOCKET_PATH)]
    socket: PathBuf,

    /// Private state directory (mode 0700, owned by daemon user)
    #[arg(long, default_value = DEFAULT_STATE_DIR)]
    state_dir: PathBuf,

    /// Disable server-side monotonic backoff (strictly for automated tests)
    #[arg(long, hide = true)]
    no_backoff: bool,
}

/// Adopts a systemd socket-activated listener (LISTEN_FDS=1, fd 3) if present.
fn adopt_systemd_socket() -> Option<UnixListener> {
    let listen_pid = std::env::var("LISTEN_PID").ok()?.parse::<u32>().ok()?;
    if listen_pid != std::process::id() {
        return None;
    }
    let listen_fds = std::env::var("LISTEN_FDS").ok()?.parse::<usize>().ok()?;
    if listen_fds < 1 {
        return None;
    }
    // Standard systemd SD_LISTEN_FDS_START = 3.
    let listener = unsafe { UnixListener::from_raw_fd(3) };
    Some(listener)
}

/// Extracts the kernel-verified peer UID via `SO_PEERCRED` on Linux.
fn peer_uid_of(stream: &UnixStream) -> io::Result<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cred.uid)
}

fn handle_client(mut stream: UnixStream, store: &mut GuardianStore) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let peer_uid = match peer_uid_of(&stream) {
        Ok(uid) => uid,
        Err(e) => {
            let resp = GuardianResponse::Error {
                message: format!("failed to authenticate peer credentials: {e}"),
            };
            let _ = write_frame(&mut stream, &resp.encode());
            return;
        }
    };

    let raw_req = match read_frame(&mut stream) {
        Ok(b) => b,
        Err(_) => return,
    };

    let req = match GuardianRequest::decode(&raw_req) {
        Ok(r) => r,
        Err(e) => {
            let resp = GuardianResponse::Error {
                message: format!("invalid request: {e}"),
            };
            let _ = write_frame(&mut stream, &resp.encode());
            return;
        }
    };

    let resp = store.handle_request(peer_uid, req);
    let encoded = resp.encode();
    let _ = write_frame(&mut stream, &encoded);
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = apply_process_hardening();

    let cli = Cli::parse();
    let mut store = GuardianStore::new(cli.state_dir.clone(), !cli.no_backoff)?;

    let (listener, owns_socket_file) = if let Some(l) = adopt_systemd_socket() {
        (l, false)
    } else {
        if let Some(parent) = cli.socket.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                fs::create_dir_all(parent)?;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o755));
            }
        }
        if cli.socket.exists() {
            let _ = fs::remove_file(&cli.socket);
        }
        let listener = UnixListener::bind(&cli.socket)?;
        // Socket itself is world-connectable; kernel SO_PEERCRED isolates every UID strictly.
        fs::set_permissions(&cli.socket, fs::Permissions::from_mode(0o666))?;
        (listener, true)
    };

    listener.set_nonblocking(true)?;

    let terminated = Arc::new(AtomicBool::new(false));
    let _ = signal_flag::register(SIGTERM, Arc::clone(&terminated));
    let _ = signal_flag::register(SIGINT, Arc::clone(&terminated));

    while !terminated.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                handle_client(stream, &mut store);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    if owns_socket_file {
        let _ = fs::remove_file(&cli.socket);
    }
    Ok(())
}
