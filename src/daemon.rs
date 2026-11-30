//! Client for the immurok daemon's Unix socket.
//!
//! The daemon (`immurok-daemon`, from the immurok Linux companion app) speaks
//! a one-request-per-connection text protocol on `/run/immurok/pam.sock`:
//! the client writes one line, the daemon answers with one final line
//! (`OK:…`, `DENY:…`, `ERROR:…`), optionally preceded by `RETRY:<n>`
//! progress lines while a fingerprint check is running. Closing the
//! connection mid-request cancels it (the daemon stops the device's LED).
//!
//! This is a from-scratch implementation of that protocol — deliberately not
//! a dependency on the companion app's crates — so this service can be built
//! and shipped on its own.
//!
//! # Trust
//!
//! We run as root and act on the daemon's "OK", so an impostor socket would
//! be an authentication bypass. Same rule as the companion app's PAM module:
//! the socket's *directory* must be a real directory (not a symlink), owned
//! by root or the daemon user, and not writable by group/other — otherwise an
//! ordinary user could have unlinked the real socket and bound their own. On
//! top of that we check the connected peer's uid (SO_PEERCRED).

use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use crate::users;

/// Name of the system user the daemon runs as.
pub const DAEMON_USER: &str = "immurok";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Plain requests (FP:LIST, …) are answered from cache or one BLE round-trip.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Upper bound for one AUTH. The daemon gives up after ~30 s of no touch;
/// this only guards against a daemon that never answers at all.
pub const AUTH_TIMEOUT: Duration = Duration::from_secs(60);
/// Longest line we accept from the daemon. Real answers are a few bytes.
const MAX_LINE: usize = 4096;

#[derive(Debug)]
pub enum DaemonError {
    /// The socket directory failed the trust check — refuse to talk.
    Untrusted(String),
    /// Could not connect (daemon not running, socket missing, timeout).
    Unavailable(String),
    /// Connected, but the conversation broke (I/O error, timeout, garbage).
    Protocol(String),
}

impl std::fmt::Display for DaemonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Untrusted(m) => write!(f, "untrusted daemon socket: {m}"),
            Self::Unavailable(m) => write!(f, "daemon unavailable: {m}"),
            Self::Protocol(m) => write!(f, "daemon protocol error: {m}"),
        }
    }
}

/// One line from the daemon, classified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Ok(String),
    Deny(String),
    Error(String),
    /// Progress during AUTH: the finger did not match, `n` tries remain.
    Retry(u8),
    /// Anything else. Never treated as success.
    Other(String),
}

impl Reply {
    pub fn parse(line: &str) -> Reply {
        let line = line.trim_end_matches(['\r', '\n']);
        if let Some(rest) = line.strip_prefix("RETRY:") {
            // Same shape the PAM module accepts: 1-2 digits, nothing else.
            if (1..=2).contains(&rest.len()) && rest.bytes().all(|b| b.is_ascii_digit()) {
                return Reply::Retry(rest.parse().unwrap_or(0));
            }
            return Reply::Other(line.to_string());
        }
        let (head, rest) = match line.split_once(':') {
            Some((h, r)) => (h, r.to_string()),
            None => (line, String::new()),
        };
        match head {
            "OK" => Reply::Ok(rest),
            "DENY" => Reply::Deny(rest),
            "ERROR" => Reply::Error(rest),
            _ => Reply::Other(line.to_string()),
        }
    }
}

/// Outcome of an AUTH request, already mapped to what fprintd clients care about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    /// The daemon approved (fingerprint matched, or a pre-auth window applied).
    Match,
    /// Wrong finger, or no touch before the daemon's timeout.
    NoMatch,
    /// The daemon refused for a reason a retry will not fix (user is not the
    /// device owner, the service is switched off in immurok's settings, the
    /// device is busy or not connected, …). Carries the daemon's reason.
    Refused(String),
    /// The daemon could not be reached, or the conversation failed.
    Failed(String),
}

/// Map the daemon's final AUTH answer to an outcome.
///
/// Only a line starting with `OK` authenticates — the same rule as the PAM
/// module. Every doubt resolves to "not a match".
pub fn auth_outcome(reply: &Reply) -> AuthOutcome {
    match reply {
        Reply::Ok(_) => AuthOutcome::Match,
        Reply::Deny(reason) if reason == "FP_DENIED" || reason == "TIMEOUT" => AuthOutcome::NoMatch,
        Reply::Deny(reason) | Reply::Error(reason) => AuthOutcome::Refused(reason.clone()),
        Reply::Retry(_) => AuthOutcome::Failed("progress line taken as final answer".into()),
        Reply::Other(line) => AuthOutcome::Failed(format!("unexpected reply {line:?}")),
    }
}

/// Is a directory with these attributes allowed to hold the daemon socket?
///
/// Port of the companion app's `immurok_dir_trusted`: a real directory, not
/// writable by group/other, owned by root or by the daemon user (systemd's
/// `RuntimeDirectory=` chowns it to the service user).
pub fn dir_trusted(is_dir: bool, mode: u32, uid: u32, daemon_uid: Option<u32>) -> bool {
    if !is_dir {
        return false;
    }
    if mode & 0o022 != 0 {
        return false;
    }
    uid == 0 || Some(uid) == daemon_uid
}

#[derive(Debug, Clone)]
pub struct DaemonClient {
    socket_dir: PathBuf,
    socket_path: PathBuf,
    /// Skip the root/daemon-user ownership checks. Only for running the
    /// service unprivileged against a fake daemon (development, tests).
    relaxed_trust: bool,
}

impl DaemonClient {
    pub fn new(socket_dir: &Path, relaxed_trust: bool) -> Self {
        Self {
            socket_dir: socket_dir.to_path_buf(),
            socket_path: socket_dir.join("pam.sock"),
            relaxed_trust,
        }
    }

    fn check_trust(&self) -> Result<(), DaemonError> {
        // symlink_metadata = lstat: a symlink planted at the path must not be
        // followed into somewhere writable.
        let md = std::fs::symlink_metadata(&self.socket_dir)
            .map_err(|e| DaemonError::Unavailable(format!("{}: {e}", self.socket_dir.display())))?;
        let mode = md.permissions().mode();
        let ok = if self.relaxed_trust {
            // Still refuse the obviously unsafe cases; accept our own uid
            // (fake daemon) as well as the real daemon user.
            dir_trusted(md.is_dir(), mode, md.uid(), users::uid_of(DAEMON_USER))
                || dir_trusted(md.is_dir(), mode, md.uid(), Some(users::current_uid()))
        } else {
            dir_trusted(md.is_dir(), mode, md.uid(), users::uid_of(DAEMON_USER))
        };
        if ok {
            Ok(())
        } else {
            Err(DaemonError::Untrusted(format!(
                "{} (uid={} mode={:04o})",
                self.socket_dir.display(),
                md.uid(),
                mode & 0o7777
            )))
        }
    }

    async fn connect(&self) -> Result<UnixStream, DaemonError> {
        self.check_trust()?;
        let stream = tokio::time::timeout(CONNECT_TIMEOUT, UnixStream::connect(&self.socket_path))
            .await
            .map_err(|_| DaemonError::Unavailable("connect timed out".into()))?
            .map_err(|e| {
                DaemonError::Unavailable(format!("{}: {e}", self.socket_path.display()))
            })?;

        let peer = peer_uid(&stream)
            .map_err(|e| DaemonError::Untrusted(format!("SO_PEERCRED failed: {e}")))?;
        let allowed = if self.relaxed_trust {
            peer == 0 || peer == users::current_uid() || Some(peer) == users::uid_of(DAEMON_USER)
        } else {
            peer == 0 || Some(peer) == users::uid_of(DAEMON_USER)
        };
        if !allowed {
            return Err(DaemonError::Untrusted(format!("socket peer uid {peer}")));
        }
        Ok(stream)
    }

    /// Send one request and return the final reply line.
    pub async fn request(&self, line: &str) -> Result<Reply, DaemonError> {
        let mut stream = self.connect().await?;
        tokio::time::timeout(REQUEST_TIMEOUT, async {
            send_line(&mut stream, line).await?;
            let mut reader = LineReader::default();
            reader
                .next_line(&mut stream)
                .await
                .map(|l| Reply::parse(&l))
        })
        .await
        .map_err(|_| DaemonError::Protocol(format!("no answer to {line:?}")))?
    }

    /// `FP:LIST` — bitmap of enrolled slots (bit n = slot n).
    pub async fn fp_list(&self) -> Result<u8, DaemonError> {
        match self.request("FP:LIST").await? {
            Reply::Ok(v) => v
                .trim()
                .parse::<u8>()
                .map_err(|_| DaemonError::Protocol(format!("bad FP:LIST bitmap {v:?}"))),
            other => Err(DaemonError::Protocol(format!("FP:LIST answered {other:?}"))),
        }
    }

    /// Ask the daemon to authenticate `user` for PAM service `service`.
    ///
    /// `on_retry(n)` is called for each mismatch the daemon reports while it
    /// keeps waiting for another touch. Dropping the returned future closes
    /// the socket, which the daemon treats as a cancel — that is how
    /// `VerifyStop` is implemented.
    pub async fn auth(
        &self,
        user: &str,
        service: &str,
        mut on_retry: impl FnMut(u8),
    ) -> AuthOutcome {
        // The daemon splits on ':' — a name containing one would shift the
        // fields. Usernames cannot contain ':' (passwd format), but refuse
        // anyway rather than trust that.
        if user.contains([':', '\n']) || service.contains([':', '\n']) {
            return AuthOutcome::Failed("invalid character in user or service".into());
        }
        let mut stream = match self.connect().await {
            Ok(s) => s,
            Err(e) => return AuthOutcome::Failed(e.to_string()),
        };
        // ":hints" asks for RETRY progress lines; a daemon that does not know
        // the field ignores it and sends only the final answer.
        let req = format!("AUTH:{user}:{service}:hints");
        let run = async {
            send_line(&mut stream, &req).await?;
            let mut reader = LineReader::default();
            loop {
                let line = reader.next_line(&mut stream).await?;
                match Reply::parse(&line) {
                    Reply::Retry(n) => on_retry(n),
                    final_reply => return Ok::<_, DaemonError>(final_reply),
                }
            }
        };
        match tokio::time::timeout(AUTH_TIMEOUT, run).await {
            Ok(Ok(reply)) => auth_outcome(&reply),
            Ok(Err(e)) => AuthOutcome::Failed(e.to_string()),
            Err(_) => AuthOutcome::Failed("daemon did not answer AUTH".into()),
        }
    }
}

async fn send_line(stream: &mut UnixStream, line: &str) -> Result<(), DaemonError> {
    stream
        .write_all(format!("{line}\n").as_bytes())
        .await
        .map_err(|e| DaemonError::Protocol(format!("write: {e}")))
}

/// Splits the byte stream into lines. The daemon's final answer is not
/// guaranteed to end in '\n', so EOF also terminates a (non-empty) line.
#[derive(Default)]
struct LineReader {
    buf: Vec<u8>,
}

impl LineReader {
    async fn next_line(&mut self, stream: &mut UnixStream) -> Result<String, DaemonError> {
        loop {
            if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=pos).collect();
                return Ok(String::from_utf8_lossy(&line[..pos]).into_owned());
            }
            if self.buf.len() > MAX_LINE {
                return Err(DaemonError::Protocol("reply line too long".into()));
            }
            let mut chunk = [0u8; 512];
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|e| DaemonError::Protocol(format!("read: {e}")))?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Err(DaemonError::Protocol("daemon closed the connection".into()));
                }
                let line = std::mem::take(&mut self.buf);
                return Ok(String::from_utf8_lossy(&line).into_owned());
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }
}

fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: valid fd, correctly sized out-buffer for SO_PEERCRED.
    let ret = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if ret == 0 {
        Ok(cred.uid)
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_replies() {
        assert_eq!(Reply::parse("OK:31\n"), Reply::Ok("31".into()));
        assert_eq!(Reply::parse("OK"), Reply::Ok(String::new()));
        assert_eq!(
            Reply::parse("DENY:FP_DENIED"),
            Reply::Deny("FP_DENIED".into())
        );
        assert_eq!(Reply::parse("ERROR:BUSY\r\n"), Reply::Error("BUSY".into()));
        assert_eq!(Reply::parse("RETRY:2"), Reply::Retry(2));
        assert_eq!(Reply::parse("RETRY:10"), Reply::Retry(10));
    }

    #[test]
    fn malformed_retry_is_not_progress() {
        assert!(matches!(Reply::parse("RETRY:"), Reply::Other(_)));
        assert!(matches!(Reply::parse("RETRY:123"), Reply::Other(_)));
        assert!(matches!(Reply::parse("RETRY:x"), Reply::Other(_)));
    }

    #[test]
    fn only_ok_authenticates() {
        assert_eq!(
            auth_outcome(&Reply::Ok("AUTHENTICATED".into())),
            AuthOutcome::Match
        );
        assert_eq!(
            auth_outcome(&Reply::Ok("PRE_AUTH".into())),
            AuthOutcome::Match
        );
        assert_eq!(
            auth_outcome(&Reply::Deny("FP_DENIED".into())),
            AuthOutcome::NoMatch
        );
        assert_eq!(
            auth_outcome(&Reply::Deny("TIMEOUT".into())),
            AuthOutcome::NoMatch
        );
        assert_eq!(
            auth_outcome(&Reply::Deny("NOT_OWNER".into())),
            AuthOutcome::Refused("NOT_OWNER".into())
        );
        assert_eq!(
            auth_outcome(&Reply::Error("BUSY".into())),
            AuthOutcome::Refused("BUSY".into())
        );
        assert!(matches!(
            auth_outcome(&Reply::Other("OKAY".into())),
            AuthOutcome::Failed(_)
        ));
        // "OKAY" must not parse as OK: the head before ':' is compared whole.
        assert!(matches!(Reply::parse("OKAY"), Reply::Other(_)));
    }

    #[test]
    fn trust_rules() {
        let d = Some(990);
        assert!(dir_trusted(true, 0o40755, 0, d));
        assert!(dir_trusted(true, 0o40755, 990, d));
        assert!(!dir_trusted(true, 0o40755, 1000, d)); // ordinary user owns it
        assert!(!dir_trusted(true, 0o40775, 0, d)); // group-writable
        assert!(!dir_trusted(true, 0o40757, 0, d)); // world-writable
        assert!(!dir_trusted(false, 0o120777, 0, d)); // symlink
        assert!(!dir_trusted(true, 0o40755, 990, None)); // no daemon user: root only
    }
}
