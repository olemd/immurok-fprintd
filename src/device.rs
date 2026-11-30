//! `net.reactivated.Fprint.Device` and `.Manager`, backed by the immurok daemon.
//!
//! One device object, `/net/reactivated/Fprint/Device/0`, standing for the
//! immurok BLE key. The usual client sequence (pam_fprintd, fprintd-verify,
//! GNOME Settings) is:
//!
//! ```text
//! GetDefaultDevice → ListEnrolledFingers(user) → Claim(user)
//!   → VerifyStart("any") … VerifyStatus(result, done) … → VerifyStop → Release
//! ```
//!
//! Verification is forwarded as the daemon's `AUTH` request — not `FP:VERIFY`
//! — so the daemon's own checks still apply: only the device owner can
//! authenticate, the per-service toggles in immurok's settings are honoured,
//! and pre-auth windows work. The fingerprint is matched on the device; we
//! only relay the verdict.
//!
//! Enrollment and deletion are not implemented yet and answer
//! `net.reactivated.Fprint.Error.Internal`.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use futures_util::StreamExt;
use tokio::sync::mpsc;
use tokio::task::AbortHandle;
use zbus::fdo::DBusProxy;
use zbus::message::Header;
use zbus::names::BusName;
use zbus::object_server::SignalEmitter;
use zbus::{Connection, interface};

use crate::caller;
use crate::daemon::{AuthOutcome, DaemonClient};
use crate::fingers::{self, FingerMap};
use crate::polkit;
use crate::users;

pub const DEVICE_PATH: &str = "/net/reactivated/Fprint/Device/0";
pub const MANAGER_PATH: &str = "/net/reactivated/Fprint/Manager";
pub const BUS_NAME: &str = "net.reactivated.Fprint";
const DEVICE_NAME: &str = "immurok fingerprint key";

/// fprintd's error names, so clients that match on them keep working.
#[derive(zbus::DBusError, Debug)]
#[zbus(prefix = "net.reactivated.Fprint.Error")]
pub enum FprintError {
    #[zbus(error)]
    ZBus(zbus::Error),
    ClaimDevice(String),
    AlreadyInUse(String),
    Internal(String),
    PermissionDenied(String),
    NoEnrolledPrints(String),
    NoActionInProgress(String),
    InvalidFingername(String),
    NoSuchDevice(String),
}

type Result<T> = std::result::Result<T, FprintError>;

/// Where the service finds things, and how strict it is.
#[derive(Debug, Clone)]
pub struct Config {
    pub socket_dir: PathBuf,
    /// The daemon's record of the device owner (a uid).
    pub owner_file: PathBuf,
    /// Our finger-name map.
    pub finger_map: PathBuf,
    /// Development mode (session bus): callers with our own uid skip polkit
    /// and the daemon socket may be owned by our uid. Never for production.
    pub dev_mode: bool,
}

/// What the current verify is doing.
enum Action {
    Idle,
    /// `gen` identifies this verify run; `task` is filled in right after
    /// spawning (None only for that instant).
    Verifying {
        generation: u64,
        task: Option<AbortHandle>,
    },
    /// Finished (VerifyStatus done=true sent); waiting for VerifyStop.
    VerifyDone,
}

struct Claim {
    id: u64,
    sender: String,
    username: String,
    action: Action,
    watcher: Option<AbortHandle>,
}

impl Drop for Claim {
    /// Releasing a claim — explicitly, or because the client vanished —
    /// cancels its verify: aborting the task drops the daemon socket, which
    /// makes the daemon cancel the touch request and stop the LED.
    fn drop(&mut self) {
        if let Action::Verifying { task: Some(t), .. } = &self.action {
            t.abort();
        }
        if let Some(w) = &self.watcher {
            w.abort();
        }
    }
}

#[derive(Default)]
struct State {
    claim: Option<Claim>,
    next_id: u64,
}

struct Shared {
    config: Config,
    daemon: DaemonClient,
    state: Mutex<State>,
}

/// Identity of a D-Bus caller.
struct Caller {
    sender: String,
    uid: u32,
    pid: Option<u32>,
    /// The caller's pidfd, when the bus hands one out (ProcessFD).
    pidfd: Option<zbus::OwnedFd>,
}

#[derive(Clone)]
pub struct Device {
    shared: Arc<Shared>,
}

impl Device {
    pub fn new(config: Config) -> Device {
        let daemon = DaemonClient::new(&config.socket_dir, config.dev_mode);
        Device {
            shared: Arc::new(Shared {
                config,
                daemon,
                state: Mutex::new(State::default()),
            }),
        }
    }

    async fn caller(&self, conn: &Connection, hdr: &Header<'_>) -> Result<Caller> {
        let sender = hdr
            .sender()
            .ok_or_else(|| FprintError::Internal("message without sender".into()))?
            .to_string();
        let creds = DBusProxy::new(conn)
            .await?
            .get_connection_credentials(BusName::try_from(sender.as_str())?)
            .await
            .map_err(|e| FprintError::Internal(format!("caller credentials: {e}")))?;
        let uid = creds
            .unix_user_id()
            .ok_or_else(|| FprintError::Internal("caller uid unknown".into()))?;
        let pid = creds.process_id();
        Ok(Caller {
            sender,
            uid,
            pid,
            pidfd: creds.into_process_fd(),
        })
    }

    async fn authorize(&self, conn: &Connection, caller: &Caller, action: &str) -> Result<()> {
        if caller.uid == 0 {
            return Ok(());
        }
        if self.shared.config.dev_mode && caller.uid == users::current_uid() {
            return Ok(());
        }
        if polkit::is_authorized(conn, &caller.sender, action).await {
            Ok(())
        } else {
            Err(FprintError::PermissionDenied(format!(
                "Not authorized: {action}"
            )))
        }
    }

    /// fprintd's username rule: "" (or your own name) means the caller;
    /// anyone else needs the setusername action.
    async fn resolve_user(
        &self,
        conn: &Connection,
        caller: &Caller,
        requested: &str,
    ) -> Result<String> {
        let own = users::name_of(caller.uid)
            .ok_or_else(|| FprintError::Internal(format!("no user for uid {}", caller.uid)))?;
        if requested.is_empty() || requested == own {
            return Ok(own);
        }
        self.authorize(conn, caller, polkit::ACTION_SETUSERNAME)
            .await?;
        if users::uid_of(requested).is_none() {
            return Err(FprintError::Internal(format!("unknown user {requested}")));
        }
        Ok(requested.to_string())
    }

    /// Fingers enrolled for `username`. Empty for anyone but the device
    /// owner (the device holds one person's prints), and empty when the
    /// daemon cannot be reached — clients such as pam_fprintd then skip the
    /// device and fall back to the password.
    async fn enrolled(&self, username: &str) -> Vec<(u8, &'static str)> {
        if let Some(owner) = read_owner(&self.shared.config.owner_file)
            && users::uid_of(username) != Some(owner)
        {
            return Vec::new();
        }
        match self.shared.daemon.fp_list().await {
            Ok(bitmap) => FingerMap::load(&self.shared.config.finger_map).resolve(bitmap),
            Err(e) => {
                tracing::warn!("cannot list prints: {e}");
                Vec::new()
            }
        }
    }

    /// Spawn a task that drops claim `id` when its client leaves the bus,
    /// so a crashed client cannot hold the device forever.
    fn watch_claimer(&self, conn: &Connection, sender: String, id: u64) -> AbortHandle {
        let conn = conn.clone();
        let shared = self.shared.clone();
        tokio::spawn(async move {
            let gone = async {
                let proxy = DBusProxy::new(&conn).await?;
                let mut changes = proxy
                    .receive_name_owner_changed_with_args(&[(0, sender.as_str())])
                    .await?;
                // It may have left before we subscribed.
                if !proxy
                    .name_has_owner(BusName::try_from(sender.as_str())?)
                    .await?
                {
                    return Ok::<_, zbus::Error>(());
                }
                while let Some(sig) = changes.next().await {
                    if sig.args().map(|a| a.new_owner().is_none()).unwrap_or(false) {
                        break;
                    }
                }
                Ok(())
            };
            if let Err(e) = gone.await {
                tracing::warn!("watching {sender} failed ({e}); releasing its claim");
            }
            let mut st = shared.state.lock().unwrap();
            if st.claim.as_ref().is_some_and(|c| c.id == id) {
                tracing::info!("claimer {sender} left the bus; releasing device");
                if let Some(c) = st.claim.as_mut() {
                    c.watcher = None; // don't abort ourselves from Drop
                }
                st.claim = None;
            }
        })
        .abort_handle()
    }
}

/// The daemon's owner record: `/var/lib/immurok/owner` holds a uid. Absent
/// (never paired, older daemon) means "no restriction", like the daemon.
fn read_owner(path: &std::path::Path) -> Option<u32> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// VerifyStatus result string for an AUTH outcome.
pub fn verify_result(outcome: &AuthOutcome) -> &'static str {
    match outcome {
        AuthOutcome::Match => "verify-match",
        AuthOutcome::NoMatch => "verify-no-match",
        AuthOutcome::Refused(r) if r == "NOT_CONNECTED" => "verify-disconnected",
        // Owner mismatch, service switched off, busy, unpaired, …: retrying
        // will not help, so report an error (pam_fprintd stops and falls
        // back to the password) instead of a no-match (it would retry).
        AuthOutcome::Refused(_) | AuthOutcome::Failed(_) => "verify-unknown-error",
    }
}

#[interface(name = "net.reactivated.Fprint.Device")]
impl Device {
    async fn list_enrolled_fingers(
        &self,
        username: &str,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> Result<Vec<String>> {
        let caller = self.caller(conn, &hdr).await?;
        self.authorize(conn, &caller, polkit::ACTION_VERIFY).await?;
        let user = self.resolve_user(conn, &caller, username).await?;
        let fingers: Vec<String> = self
            .enrolled(&user)
            .await
            .into_iter()
            .map(|(_, name)| name.to_string())
            .collect();
        if fingers.is_empty() {
            return Err(FprintError::NoEnrolledPrints(format!(
                "No prints enrolled for {user}"
            )));
        }
        Ok(fingers)
    }

    async fn claim(
        &self,
        username: &str,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> Result<()> {
        let caller = self.caller(conn, &hdr).await?;
        // fprintd lets a client claim for either purpose.
        if self
            .authorize(conn, &caller, polkit::ACTION_VERIFY)
            .await
            .is_err()
        {
            self.authorize(conn, &caller, polkit::ACTION_ENROLL).await?;
        }
        let user = self.resolve_user(conn, &caller, username).await?;

        let id = {
            let mut st = self.shared.state.lock().unwrap();
            if st.claim.is_some() {
                return Err(FprintError::AlreadyInUse(
                    "Device already in use by another user".into(),
                ));
            }
            st.next_id += 1;
            let id = st.next_id;
            st.claim = Some(Claim {
                id,
                sender: caller.sender.clone(),
                username: user.clone(),
                action: Action::Idle,
                watcher: None,
            });
            id
        };
        let watcher = self.watch_claimer(conn, caller.sender.clone(), id);
        let mut st = self.shared.state.lock().unwrap();
        match st.claim.as_mut() {
            Some(c) if c.id == id => c.watcher = Some(watcher),
            _ => watcher.abort(), // already released again
        }
        tracing::info!("device claimed by {} for {user}", caller.sender);
        Ok(())
    }

    async fn release(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> Result<()> {
        let caller = self.caller(conn, &hdr).await?;
        let mut st = self.shared.state.lock().unwrap();
        match &st.claim {
            Some(c) if c.sender == caller.sender => {
                st.claim = None;
                Ok(())
            }
            _ => Err(FprintError::ClaimDevice(
                "Device was not claimed before use".into(),
            )),
        }
    }

    async fn verify_start(
        &self,
        finger_name: &str,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<()> {
        let caller = self.caller(conn, &hdr).await?;
        self.authorize(conn, &caller, polkit::ACTION_VERIFY).await?;
        if finger_name != "any" && !fingers::is_valid_finger(finger_name) {
            return Err(FprintError::InvalidFingername(format!(
                "Invalid finger name {finger_name}"
            )));
        }

        // Who started this PAM conversation, and for which service. Never
        // from anything the caller can choose: see caller.rs.
        let identity = caller::identify(
            caller.uid,
            caller.pid,
            caller.pidfd.as_ref().map(std::os::fd::AsFd::as_fd),
        )
        .map_err(|e| {
            tracing::warn!(
                "refusing verify from {}: cannot identify caller: {e}",
                caller.sender
            );
            FprintError::PermissionDenied("Cannot identify the requesting process".into())
        })?;

        // Reserve the device for this verify before the first await, so two
        // overlapping VerifyStart calls cannot both get through.
        let (claim_id, generation, username) = {
            let mut st = self.shared.state.lock().unwrap();
            st.next_id += 1;
            let generation = st.next_id;
            let c = match st.claim.as_mut() {
                Some(c) if c.sender == caller.sender => c,
                _ => {
                    return Err(FprintError::ClaimDevice(
                        "Device was not claimed before use".into(),
                    ));
                }
            };
            if matches!(c.action, Action::Verifying { .. }) {
                return Err(FprintError::AlreadyInUse(
                    "Verification already in progress".into(),
                ));
            }
            c.action = Action::Verifying {
                generation,
                task: None,
            };
            (c.id, generation, c.username.clone())
        };
        let undo = |shared: &Shared| {
            let mut st = shared.state.lock().unwrap();
            if let Some(c) = st.claim.as_mut().filter(|c| c.id == claim_id) {
                c.action = Action::Idle;
            }
        };

        // Only the user who started the conversation may be verified: stops
        // another user's `su <owner>` or `pkexec` (owner picked as admin)
        // from being approved by the owner's touch.
        let target_uid = users::uid_of(&username);
        if !target_uid.is_some_and(|t| caller::may_verify(identity.requester, t)) {
            undo(&self.shared);
            tracing::warn!(
                "refusing verify for {username}: requested by {:?} via {}",
                identity.requester,
                caller.sender
            );
            return Err(FprintError::PermissionDenied(format!(
                "Fingerprint can only authenticate the user who asked, not {username}"
            )));
        }

        let enrolled = self.enrolled(&username).await;
        let wanted_enrolled =
            finger_name == "any" || enrolled.iter().any(|(_, n)| *n == finger_name);
        if enrolled.is_empty() || !wanted_enrolled {
            undo(&self.shared);
            return Err(FprintError::NoEnrolledPrints(format!(
                "No prints enrolled for {username}"
            )));
        }

        // The device matches any of its enrolled prints; it cannot be told to
        // accept only one finger. So a specific finger_name is accepted (if
        // enrolled) but any enrolled finger will verify.
        let service = identity.service;
        tracing::info!(
            "verify for {username} (service {service}) by {}",
            caller.sender
        );
        emitter.verify_finger_selected(finger_name).await?;

        let shared = self.shared.clone();
        let emitter = emitter.to_owned();
        let task = tokio::spawn(async move {
            let (tx, mut rx) = mpsc::unbounded_channel();
            let auth = shared.daemon.auth(&username, service, move |n| {
                let _ = tx.send(n);
            });
            tokio::pin!(auth);
            let outcome = loop {
                tokio::select! {
                    outcome = &mut auth => break outcome,
                    Some(remaining) = rx.recv() => {
                        tracing::info!("finger did not match, {remaining} tries left");
                        let _ = emitter.verify_status("verify-retry-scan", false).await;
                    }
                }
            };
            let result = verify_result(&outcome);
            tracing::info!("verify for {username}: {outcome:?} -> {result}");

            // Mark done *before* signalling, so a VerifyStop sent in reaction
            // to the signal finds the verify finished.
            let still_ours = {
                let mut st = shared.state.lock().unwrap();
                match st.claim.as_mut() {
                    Some(c)
                        if c.id == claim_id
                            && matches!(c.action, Action::Verifying { generation: g, .. } if g == generation) =>
                    {
                        c.action = Action::VerifyDone;
                        true
                    }
                    _ => false,
                }
            };
            if still_ours {
                let _ = emitter.verify_status(result, true).await;
            }
        });

        let mut st = self.shared.state.lock().unwrap();
        match st.claim.as_mut() {
            Some(Claim {
                id,
                action:
                    Action::Verifying {
                        generation: g,
                        task: slot,
                    },
                ..
            }) if *id == claim_id && *g == generation => {
                *slot = Some(task.abort_handle());
            }
            // Finished already (VerifyDone) — nothing to abort later. Or
            // released/stopped meanwhile — make sure it does not run on.
            Some(Claim {
                id,
                action: Action::VerifyDone,
                ..
            }) if *id == claim_id => {}
            _ => task.abort(),
        }
        Ok(())
    }

    async fn verify_stop(
        &self,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> Result<()> {
        let caller = self.caller(conn, &hdr).await?;
        let mut st = self.shared.state.lock().unwrap();
        let c = match st.claim.as_mut() {
            Some(c) if c.sender == caller.sender => c,
            _ => {
                return Err(FprintError::ClaimDevice(
                    "Device was not claimed before use".into(),
                ));
            }
        };
        match std::mem::replace(&mut c.action, Action::Idle) {
            Action::Verifying { task, .. } => {
                if let Some(t) = task {
                    t.abort(); // closes the daemon socket → daemon cancels
                }
                Ok(())
            }
            Action::VerifyDone => Ok(()),
            Action::Idle => Err(FprintError::NoActionInProgress(
                "No verification in progress".into(),
            )),
        }
    }

    async fn enroll_start(&self, _finger_name: &str) -> Result<()> {
        Err(FprintError::Internal(
            "Enrollment is not supported yet; use the immurok app".into(),
        ))
    }

    async fn enroll_stop(&self) -> Result<()> {
        Err(FprintError::NoActionInProgress(
            "No enrollment in progress".into(),
        ))
    }

    async fn delete_enrolled_fingers(&self, _username: &str) -> Result<()> {
        Err(FprintError::Internal(
            "Deletion is not supported yet; use the immurok app".into(),
        ))
    }

    async fn delete_enrolled_fingers2(&self) -> Result<()> {
        Err(FprintError::Internal(
            "Deletion is not supported yet; use the immurok app".into(),
        ))
    }

    async fn delete_enrolled_finger(&self, _finger_name: &str) -> Result<()> {
        Err(FprintError::Internal(
            "Deletion is not supported yet; use the immurok app".into(),
        ))
    }

    #[zbus(signal)]
    async fn verify_finger_selected(
        emitter: &SignalEmitter<'_>,
        finger_name: &str,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn verify_status(
        emitter: &SignalEmitter<'_>,
        result: &str,
        done: bool,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn enroll_status(
        emitter: &SignalEmitter<'_>,
        result: &str,
        done: bool,
    ) -> zbus::Result<()>;

    #[zbus(property(emits_changed_signal = "const"), name = "name")]
    fn name(&self) -> &str {
        DEVICE_NAME
    }

    /// Unknown until enrollment is implemented (fprintd uses -1 for "undefined").
    #[zbus(property(emits_changed_signal = "const"), name = "num-enroll-stages")]
    fn num_enroll_stages(&self) -> i32 {
        -1
    }

    #[zbus(property(emits_changed_signal = "const"), name = "scan-type")]
    fn scan_type(&self) -> &str {
        "press"
    }

    // The daemon does not report finger presence; these stay false.
    #[zbus(property(emits_changed_signal = "false"), name = "finger-present")]
    fn finger_present(&self) -> bool {
        false
    }

    #[zbus(property(emits_changed_signal = "false"), name = "finger-needed")]
    fn finger_needed(&self) -> bool {
        false
    }
}

pub struct Manager;

#[interface(name = "net.reactivated.Fprint.Manager")]
impl Manager {
    fn get_devices(&self) -> Vec<zbus::OwnedObjectPath> {
        vec![zbus::OwnedObjectPath::try_from(DEVICE_PATH).expect("valid path")]
    }

    fn get_default_device(&self) -> zbus::OwnedObjectPath {
        zbus::OwnedObjectPath::try_from(DEVICE_PATH).expect("valid path")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_results() {
        assert_eq!(verify_result(&AuthOutcome::Match), "verify-match");
        assert_eq!(verify_result(&AuthOutcome::NoMatch), "verify-no-match");
        assert_eq!(
            verify_result(&AuthOutcome::Refused("NOT_CONNECTED".into())),
            "verify-disconnected"
        );
        assert_eq!(
            verify_result(&AuthOutcome::Refused("NOT_OWNER".into())),
            "verify-unknown-error"
        );
        assert_eq!(
            verify_result(&AuthOutcome::Failed("x".into())),
            "verify-unknown-error"
        );
    }

    #[test]
    fn owner_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("owner");
        assert_eq!(read_owner(&p), None);
        std::fs::write(&p, "1000\n").unwrap();
        assert_eq!(read_owner(&p), Some(1000));
        std::fs::write(&p, "junk").unwrap();
        assert_eq!(read_owner(&p), None);
    }
}
