//! Who is asking: the PAM service name and the requesting user behind a
//! fprintd client.
//!
//! Two decisions depend on the calling process, and both must come from
//! facts the caller cannot choose.
//!
//! # The PAM service name
//!
//! The immurok daemon decides per PAM service whether a touch may answer it
//! (the Features page: sudo / polkit / screen unlock), and it approves some
//! services *without a touch* for a few seconds after certain events (3 s of
//! `polkit-1`/`login` after a fingerprint screen unlock, 10 s of `sudo` after
//! an `imk run --agent` approval). fprintd's D-Bus API never says which
//! service is asking, so we infer it:
//!
//! - **Only root callers get a named service.** Every real PAM host we map
//!   (sudo, polkit's helper, gdm's session worker) talks to us as root. An
//!   unprivileged caller always gets `"fprintd"`.
//! - **The host is identified by its executable, not its name.** We resolve
//!   `/proc/<pid>/exe` and compare the full path against a fixed list in
//!   root-owned directories. `/proc/<pid>/comm` is *not* used: it is the
//!   basename of whatever path was exec'd, so starting setuid sudo through a
//!   symlink called `login` would choose the service.
//! - **Hosts not on the list get `"fprintd"`**, which is in no touch-free
//!   window. That includes su, login(1) and screen lockers.
//!
//! # The requesting user
//!
//! The daemon checks that an AUTH is *for* the device owner, but not who
//! *asked*. So another local user running `su <owner>`, or `pkexec` with
//! the owner picked as the admin identity, would get a request approved by
//! the owner's next touch (for example the touch that unlocks the screen).
//! We close that here: a verify is only forwarded when the user who started
//! the PAM conversation is the user being authenticated.
//!
//! - **Unprivileged caller** (fprintd-verify, a screen locker running as the
//!   user): the requester is the caller.
//! - **sudo, su and other root PAM hosts**: the requester is the host's *real*
//!   uid, which is the user who ran it.
//! - **polkit's socket-activated helper** (polkit ≥ 124) runs as root for
//!   everyone; its stdin is the connection from the polkit agent that asked,
//!   so the requester is that socket's peer uid. We read it by copying the
//!   helper's fd 0 (`pidfd_getfd`) and asking `SO_PEERCRED`. An older setuid
//!   helper has the requester as its real uid instead.
//! - **gdm's session worker** stands for someone physically at the greeter.
//!
//! Anything we cannot work out is refused (the PAM stack falls back to the
//! password). /proc is read while holding a pidfd for the process, and the
//! process is confirmed alive afterwards, so a recycled PID cannot swap a
//! different process in.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;

/// The service name used for every caller we cannot positively identify.
pub const FALLBACK_SERVICE: &str = "fprintd";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Host {
    Sudo,
    PolkitHelper,
    GdmWorker,
    Other,
}

/// Real (symlink-resolved) executable paths of the PAM hosts we recognise.
/// Only paths in directories ordinary users cannot write to.
const KNOWN_HOSTS: &[(&str, Host)] = &[
    ("/usr/bin/sudo", Host::Sudo),
    // polkit's helper: Debian/Arch put it here; Fedora uses libexec.
    (
        "/usr/lib/polkit-1/polkit-agent-helper-1",
        Host::PolkitHelper,
    ),
    ("/usr/libexec/polkit-agent-helper-1", Host::PolkitHelper),
    // gdm's session worker runs the gdm-fingerprint conversation.
    ("/usr/libexec/gdm-session-worker", Host::GdmWorker),
    ("/usr/lib/gdm-session-worker", Host::GdmWorker),
];

fn host_for_exe(exe: &Path) -> Host {
    KNOWN_HOSTS
        .iter()
        .find(|(path, _)| Path::new(path) == exe)
        .map(|(_, host)| *host)
        .unwrap_or(Host::Other)
}

fn service_for_host(host: Host) -> &'static str {
    match host {
        Host::Sudo => "sudo",
        Host::PolkitHelper => "polkit-1",
        Host::GdmWorker => "gdm-fingerprint",
        Host::Other => FALLBACK_SERVICE,
    }
}

/// PAM service for a process whose resolved executable is `exe`.
#[cfg(test)]
fn service_for_exe(exe: &Path) -> &'static str {
    service_for_host(host_for_exe(exe))
}

/// Who started the PAM conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Requester {
    /// A local user, by uid.
    User(u32),
    /// Someone at the display manager's greeter (gdm's session worker).
    Greeter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    pub requester: Requester,
    pub service: &'static str,
}

/// May `requester` have `target_uid` verified? Only themselves (or the
/// greeter, which is physical presence at the login screen).
pub fn may_verify(requester: Requester, target_uid: u32) -> bool {
    match requester {
        Requester::Greeter => true,
        Requester::User(uid) => uid == target_uid,
    }
}

/// Identify a D-Bus caller: `uid` comes from the bus daemon (not
/// spoofable); `pid` and the optional `pidfd` (ProcessFD, when the bus
/// provides one) identify its process.
pub fn identify(
    uid: u32,
    pid: Option<u32>,
    pidfd: Option<BorrowedFd<'_>>,
) -> Result<Identity, String> {
    if uid != 0 {
        return Ok(Identity {
            requester: Requester::User(uid),
            service: FALLBACK_SERVICE,
        });
    }
    let pid = pid.ok_or("root caller without a process id")?;
    let owned;
    let pidfd = match pidfd {
        Some(fd) => fd,
        None => {
            owned = pidfd_open(pid).map_err(|e| format!("pidfd_open({pid}): {e}"))?;
            owned.as_fd()
        }
    };

    let exe =
        std::fs::read_link(format!("/proc/{pid}/exe")).map_err(|e| format!("exe of {pid}: {e}"))?;
    let host = host_for_exe(&exe);
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|e| format!("status of {pid}: {e}"))?;
    let real_uid = parse_real_uid(&status).ok_or_else(|| format!("no Uid line for {pid}"))?;

    let requester = match host {
        Host::GdmWorker => Requester::Greeter,
        // Socket-activated helper (runs as root): the agent at the other end
        // of its stdin is who asked.
        Host::PolkitHelper if real_uid == 0 => {
            let sock = pidfd_getfd(pidfd, 0).map_err(|e| format!("pidfd_getfd({pid}, 0): {e}"))?;
            Requester::User(
                peer_uid_of_fd(sock.as_raw_fd()).map_err(|e| format!("helper's agent: {e}"))?,
            )
        }
        _ => Requester::User(real_uid),
    };

    // Everything above was read while holding the pidfd. If the process is
    // still alive now, the PID was not recycled in between.
    if !pidfd_alive(pidfd) {
        return Err(format!("process {pid} exited while being identified"));
    }
    Ok(Identity {
        requester,
        service: service_for_host(host),
    })
}

/// Real uid (first field of `Uid:`) from `/proc/<pid>/status`.
fn parse_real_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|v| v.parse().ok())
}

/// SO_PEERCRED uid of a connected Unix socket.
pub fn peer_uid_of_fd(fd: RawFd) -> io::Result<u32> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: correctly sized out-buffer for SO_PEERCRED; fd is ours.
    let ret = unsafe {
        libc::getsockopt(
            fd,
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

fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: plain syscall; on success it returns a new fd we own.
    let r = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0u32) };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(r as RawFd) })
    }
}

/// Duplicate fd `target` of the process behind `pidfd` into ours. Needs
/// ptrace access to it (root has CAP_SYS_PTRACE) and the syscall allowed by
/// the unit's SystemCallFilter (our drop-in adds it).
fn pidfd_getfd(pidfd: BorrowedFd<'_>, target: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: plain syscall; on success it returns a new fd we own.
    let r = unsafe { libc::syscall(libc::SYS_pidfd_getfd, pidfd.as_raw_fd(), target, 0u32) };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(r as RawFd) })
    }
}

/// Is the process behind `pidfd` still running? (Signal 0 = existence check.)
fn pidfd_alive(pidfd: BorrowedFd<'_>) -> bool {
    // SAFETY: plain syscall with a null siginfo.
    let r = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            0,
            std::ptr::null::<libc::siginfo_t>(),
            0u32,
        )
    };
    r == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn known_hosts_by_full_path() {
        assert_eq!(service_for_exe(Path::new("/usr/bin/sudo")), "sudo");
        assert_eq!(
            service_for_exe(Path::new("/usr/lib/polkit-1/polkit-agent-helper-1")),
            "polkit-1"
        );
        assert_eq!(
            service_for_exe(Path::new("/usr/libexec/gdm-session-worker")),
            "gdm-fingerprint"
        );
    }

    #[test]
    fn same_basename_elsewhere_is_not_trusted() {
        assert_eq!(service_for_exe(Path::new("/home/x/bin/sudo")), "fprintd");
        assert_eq!(
            service_for_exe(Path::new("/tmp/polkit-agent-helper-1")),
            "fprintd"
        );
        assert_eq!(
            service_for_exe(Path::new("/usr/bin/sudo (deleted)")),
            "fprintd"
        );
    }

    #[test]
    fn hosts_in_the_unlock_window_are_never_named() {
        for exe in [
            "/usr/bin/su",
            "/usr/bin/login",
            "/usr/bin/swaylock",
            "/usr/bin/hyprlock",
        ] {
            assert_eq!(service_for_exe(Path::new(exe)), "fprintd", "{exe}");
        }
    }

    #[test]
    fn unprivileged_caller_is_its_own_requester() {
        let id = identify(1000, Some(std::process::id()), None).unwrap();
        assert_eq!(
            id,
            Identity {
                requester: Requester::User(1000),
                service: "fprintd"
            }
        );
    }

    #[test]
    fn root_caller_needs_a_pid() {
        assert!(identify(0, None, None).is_err());
    }

    #[test]
    fn only_yourself_or_the_greeter() {
        assert!(may_verify(Requester::User(1000), 1000));
        assert!(!may_verify(Requester::User(1001), 1000)); // su / pkexec by someone else
        assert!(!may_verify(Requester::User(0), 1000)); // root-run host, e.g. sshd, login
        assert!(may_verify(Requester::Greeter, 1000));
    }

    #[test]
    fn parses_real_uid() {
        let status = "Name:\tsudo\nUid:\t1000\t0\t0\t0\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(parse_real_uid(status), Some(1000));
        assert_eq!(parse_real_uid("Name:\tx\n"), None);
    }

    /// Regression test for the comm-spoofing bug: a process started through
    /// a symlink named after a PAM host has that name in `comm`, but `exe`
    /// still points at the real binary.
    #[test]
    fn symlink_named_after_a_host_is_not_that_host() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("polkit-agent-helper-1");
        std::os::unix::fs::symlink("/bin/sleep", &link).unwrap();
        let mut child = Command::new(&link).arg("5").spawn().unwrap();
        let pid = child.id();
        // spawn() can return between fork and exec; wait for the exec so we
        // look at sleep, not at a copy of the test binary.
        let me = std::fs::read_link("/proc/self/exe").unwrap();
        for _ in 0..200 {
            match std::fs::read_link(format!("/proc/{pid}/exe")) {
                Ok(exe) if exe != me => break,
                _ => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        }

        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap();
        assert!(
            comm.starts_with("polkit-agent-he"),
            "comm is spoofed: {comm:?}"
        );
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
        assert_eq!(service_for_exe(&exe), "fprintd", "exe is {}", exe.display());

        child.kill().unwrap();
        child.wait().unwrap();
    }

    /// The socket-activated polkit path: copy a child's stdin socket with
    /// pidfd_getfd and read the peer at the other end (us).
    #[test]
    fn reads_peer_of_another_processes_stdin_socket() {
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut child = Command::new("/bin/sleep")
            .arg("5")
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .spawn()
            .unwrap();
        let pidfd = pidfd_open(child.id()).unwrap();
        match pidfd_getfd(pidfd.as_fd(), 0) {
            Ok(sock) => {
                // The peer of the child's stdin is our end of the pair.
                assert_eq!(
                    peer_uid_of_fd(sock.as_raw_fd()).unwrap(),
                    crate::users::current_uid()
                );
            }
            // Kernels/sandboxes without ptrace access to children: skip.
            Err(e) if e.raw_os_error() == Some(libc::EPERM) => {
                eprintln!("pidfd_getfd not permitted here: {e}")
            }
            Err(e) => panic!("pidfd_getfd: {e}"),
        }
        assert!(pidfd_alive(pidfd.as_fd()));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(!pidfd_alive(pidfd.as_fd()));
        drop(ours);
    }
}
