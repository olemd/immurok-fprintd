//! Working out which PAM service a fprintd client is verifying for.
//!
//! The immurok daemon decides per PAM service whether a touch may answer it
//! (the Features page: sudo / polkit / screen unlock), and binds pre-auth
//! windows to a service name. fprintd's D-Bus API never says which service
//! is asking, so we infer it from the calling process: `pam_fprintd` talks to
//! us from inside the PAM host (sudo, polkit's helper, gdm's session worker).
//!
//! The guess only ever picks *which policy bucket* applies; the daemon still
//! requires a matching touch on the device for every bucket. A process we do
//! not recognise lands in "fprintd", which the daemon files under its
//! sudo/"everything else" toggle.

/// PAM service name to report for a caller whose `/proc/<pid>/comm` is `comm`.
///
/// `comm` is truncated by the kernel to 15 bytes, hence the prefixes.
pub fn service_for_comm(comm: &str) -> &'static str {
    let comm = comm.trim_end();
    match comm {
        "sudo" => "sudo",
        "su" => "su",
        "login" => "login",
        // polkit-agent-helper-1, the setuid helper polkit agents spawn.
        c if c.starts_with("polkit-agent-he") => "polkit-1",
        // gdm-session-worker running the gdm-fingerprint PAM conversation.
        c if c.starts_with("gdm-session-wor") => "gdm-fingerprint",
        // Other greeters / lockers: the daemon files anything containing
        // "login" under its screen-unlock toggle.
        "sddm-helper" | "kscreenlocker_g" | "hyprlock" | "swaylock" | "gtklock" => "login",
        _ => "fprintd",
    }
}

/// Look up the PAM service for a caller PID. PIDs can be reused, but the
/// window between the D-Bus call and this read is tiny and a wrong guess
/// only changes the policy bucket, never skips the touch.
pub fn service_for_pid(pid: u32) -> &'static str {
    match std::fs::read_to_string(format!("/proc/{pid}/comm")) {
        Ok(comm) => service_for_comm(&comm),
        Err(_) => "fprintd",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_hosts() {
        assert_eq!(service_for_comm("sudo\n"), "sudo");
        assert_eq!(service_for_comm("polkit-agent-he\n"), "polkit-1");
        assert_eq!(service_for_comm("gdm-session-wor\n"), "gdm-fingerprint");
        assert_eq!(service_for_comm("kscreenlocker_g"), "login");
        assert_eq!(service_for_comm("login"), "login");
    }

    #[test]
    fn unknown_is_fprintd() {
        assert_eq!(service_for_comm("fprintd-verify"), "fprintd");
        assert_eq!(service_for_comm(""), "fprintd");
        // Must not match on substrings: "sudoedit-ish" is not sudo.
        assert_eq!(service_for_comm("sudo-wrapper"), "fprintd");
    }

    #[test]
    fn own_pid_resolves() {
        // The test binary is not a known host.
        assert_eq!(service_for_pid(std::process::id()), "fprintd");
    }
}
