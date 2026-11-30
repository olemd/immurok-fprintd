//! Working out which PAM service a fprintd client is verifying for.
//!
//! The immurok daemon decides per PAM service whether a touch may answer it
//! (the Features page: sudo / polkit / screen unlock), and it approves some
//! services *without a touch* for a few seconds after certain events (3 s of
//! `polkit-1`/`login` after a fingerprint screen unlock, 10 s of `sudo` after
//! an `imk run --agent` approval). fprintd's D-Bus API never says which
//! service is asking, so we infer it from the calling process: `pam_fprintd`
//! talks to us from inside the PAM host.
//!
//! Because the service name can skip the touch, it must come from something
//! the caller cannot choose:
//!
//! - **Only root callers get a named service.** Every real PAM host we map
//!   (sudo, polkit's helper, gdm's session worker) talks to us as root. An
//!   unprivileged caller always gets `"fprintd"`.
//! - **The host is identified by its executable, not its name.** We resolve
//!   `/proc/<pid>/exe` (the binary actually running) and compare the full
//!   path against a fixed list in root-owned system directories.
//!   `/proc/<pid>/comm` is *not* used: it is the basename of whatever path
//!   was exec'd, so starting setuid sudo through a symlink called `login` or
//!   `polkit-agent-helper-1` would choose the service.
//! - **Hosts not on the list get `"fprintd"`**, which is in no touch-free
//!   window and which the daemon files under its sudo/"everything else"
//!   toggle. That includes su, login(1) and screen lockers: `login` is in the
//!   post-unlock window, and lockers run as the user anyway.

use std::path::Path;

/// The service name used for every caller we cannot positively identify.
pub const FALLBACK_SERVICE: &str = "fprintd";

/// Real (symlink-resolved) executable paths of the PAM hosts we recognise,
/// with the PAM service each one runs. Only paths in directories ordinary
/// users cannot write to, so nobody can place a link or copy there.
const KNOWN_HOSTS: &[(&str, &str)] = &[
    ("/usr/bin/sudo", "sudo"),
    // polkit's helper: Debian/Arch put it here; Fedora uses libexec.
    ("/usr/lib/polkit-1/polkit-agent-helper-1", "polkit-1"),
    ("/usr/libexec/polkit-agent-helper-1", "polkit-1"),
    // gdm's session worker runs the gdm-fingerprint conversation.
    ("/usr/libexec/gdm-session-worker", "gdm-fingerprint"),
    ("/usr/lib/gdm-session-worker", "gdm-fingerprint"),
];

/// PAM service for a process whose resolved executable is `exe`.
pub fn service_for_exe(exe: &Path) -> &'static str {
    KNOWN_HOSTS
        .iter()
        .find(|(path, _)| Path::new(path) == exe)
        .map(|(_, service)| *service)
        .unwrap_or(FALLBACK_SERVICE)
}

/// PAM service for a D-Bus caller with uid `uid` (from the bus daemon, so
/// not spoofable) and process id `pid`.
///
/// A PID can be reused, but only by a process that is then itself running
/// one of the listed binaries as root, which an attacker cannot arrange
/// without already being root.
pub fn service_for_caller(uid: u32, pid: Option<u32>) -> &'static str {
    if uid != 0 {
        return FALLBACK_SERVICE;
    }
    let Some(pid) = pid else {
        return FALLBACK_SERVICE;
    };
    // read_link of /proc/<pid>/exe yields the resolved path of the running
    // image (with " (deleted)" appended if it was replaced, which then
    // matches nothing and falls back).
    match std::fs::read_link(format!("/proc/{pid}/exe")) {
        Ok(exe) => service_for_exe(&exe),
        Err(_) => FALLBACK_SERVICE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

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
        // A copy or link of sudo in a user-writable place must not count.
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
        // su, login(1) and lockers used to map to services in the daemon's
        // touch-free post-unlock window; they must fall back now.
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
    fn unprivileged_callers_always_get_the_fallback() {
        // Even if the pid really is sudo, a non-root D-Bus caller is not it.
        assert_eq!(
            service_for_caller(1000, Some(std::process::id())),
            "fprintd"
        );
        assert_eq!(service_for_caller(0, None), "fprintd");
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
}
