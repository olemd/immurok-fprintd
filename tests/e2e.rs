//! End-to-end: the real binary on a private D-Bus bus, talking to a fake
//! immurok daemon socket, driven the way pam_fprintd drives fprintd.
//!
//! Needs `dbus-daemon` on PATH; skipped (with a note) otherwise.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

const BUS: &str = "net.reactivated.Fprint";
const DEV: &str = "/net/reactivated/Fprint/Device/0";
const DEV_IFACE: &str = "net.reactivated.Fprint.Device";

/// How the fake daemon answers AUTH.
#[derive(Clone)]
enum AuthScript {
    /// Send these lines, then close.
    Lines(Vec<&'static str>),
    /// Never answer; report when the client hangs up.
    Hang,
}

struct FakeDaemon {
    requests: Arc<Mutex<Vec<String>>>,
    hung_up: Arc<tokio::sync::Notify>,
}

fn start_fake_daemon(dir: &Path, bitmap: u8, auth: AuthScript) -> FakeDaemon {
    let listener = UnixListener::bind(dir.join("pam.sock")).unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let hung_up = Arc::new(tokio::sync::Notify::new());
    let (reqs, hung) = (requests.clone(), hung_up.clone());
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            let (reqs, hung, auth) = (reqs.clone(), hung.clone(), auth.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 1024];
                let n = s.read(&mut buf).await.unwrap();
                let line = String::from_utf8_lossy(&buf[..n]).trim_end().to_string();
                reqs.lock().unwrap().push(line.clone());
                if line == "FP:LIST" {
                    let _ = s.write_all(format!("OK:{bitmap}\n").as_bytes()).await;
                } else if line.starts_with("AUTH:") {
                    match auth {
                        AuthScript::Lines(lines) => {
                            for l in lines {
                                let _ = s.write_all(format!("{l}\n").as_bytes()).await;
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                        AuthScript::Hang => {
                            // Read returns 0 when the client closes.
                            let _ = s.read(&mut buf).await;
                            hung.notify_one();
                        }
                    }
                } else {
                    let _ = s.write_all(b"ERROR:UNKNOWN\n").await;
                }
            });
        }
    });
    FakeDaemon { requests, hung_up }
}

struct Env {
    _tmp: tempfile::TempDir,
    bus: Child,
    service: Child,
    address: String,
    dir: PathBuf,
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = self.service.kill();
        let _ = self.service.wait();
        let _ = self.bus.kill();
        let _ = self.bus.wait();
    }
}

/// Private bus + socket dir. Returns None when dbus-daemon is unavailable.
fn setup(owner_uid: Option<u32>) -> Option<(tempfile::TempDir, Child, String, PathBuf)> {
    let mut bus = match Command::new("dbus-daemon")
        .args(["--session", "--nofork", "--nopidfile", "--print-address=1"])
        .stdout(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => {
            eprintln!("dbus-daemon not found; skipping e2e test");
            return None;
        }
    };
    let mut address = String::new();
    BufReader::new(bus.stdout.take().unwrap())
        .read_line(&mut address)
        .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let run = tmp.path().join("run");
    std::fs::create_dir(&run).unwrap();
    std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();
    if let Some(uid) = owner_uid {
        std::fs::write(tmp.path().join("owner"), uid.to_string()).unwrap();
    }
    Some((tmp, bus, address.trim().to_string(), run))
}

fn start_service(tmp: tempfile::TempDir, bus: Child, address: String, run: PathBuf) -> Env {
    let service = Command::new(env!("CARGO_BIN_EXE_immurok-fprintd"))
        .arg("--session")
        .arg("--socket-dir")
        .arg(&run)
        .arg("--owner-file")
        .arg(tmp.path().join("owner"))
        .arg("--state-dir")
        .arg(tmp.path())
        .env("DBUS_SESSION_BUS_ADDRESS", &address)
        .env("RUST_LOG", "debug")
        .spawn()
        .unwrap();
    Env {
        _tmp: tmp,
        bus,
        service,
        address,
        dir: run,
    }
}

async fn client(env: &Env) -> (zbus::Connection, zbus::Proxy<'static>) {
    let conn = zbus::connection::Builder::address(env.address.as_str())
        .build()
        .await
        .unwrap();
    let dbus = zbus::fdo::DBusProxy::new(&conn).await.unwrap();
    for _ in 0..100 {
        if dbus.name_has_owner(BUS.try_into().unwrap()).await.unwrap() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let proxy = zbus::Proxy::new(&conn, BUS, DEV, DEV_IFACE).await.unwrap();
    (conn, proxy)
}

fn my_uid() -> u32 {
    unsafe { libc::getuid() }
}

fn my_name() -> String {
    std::env::var("USER").unwrap_or_else(|_| {
        String::from_utf8(Command::new("id").arg("-un").output().unwrap().stdout)
            .unwrap()
            .trim()
            .to_string()
    })
}

fn err_name(e: zbus::Error) -> String {
    match e {
        zbus::Error::MethodError(name, _, _) => name.to_string(),
        other => format!("{other:?}"),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn verify_match_with_retry() {
    let Some((tmp, bus, addr, run)) = setup(Some(my_uid())) else {
        return;
    };
    let fake = start_fake_daemon(
        &run,
        0b011,
        AuthScript::Lines(vec!["RETRY:2", "OK:AUTHENTICATED"]),
    );
    let env = start_service(tmp, bus, addr, run);
    let (_c, dev) = client(&env).await;

    let mut fingers: Vec<String> = dev.call("ListEnrolledFingers", &("",)).await.unwrap();
    fingers.sort();
    assert_eq!(fingers, vec!["left-index-finger", "right-index-finger"]);

    let mut statuses = dev.receive_signal("VerifyStatus").await.unwrap();
    let () = dev.call("Claim", &("",)).await.unwrap();
    let () = dev.call("VerifyStart", &("any",)).await.unwrap();

    let mut got = Vec::new();
    while let Ok(Some(msg)) = tokio::time::timeout(Duration::from_secs(5), statuses.next()).await {
        let (result, done): (String, bool) = msg.body().deserialize().unwrap();
        got.push((result, done));
        if done {
            break;
        }
    }
    assert_eq!(
        got,
        vec![
            ("verify-retry-scan".into(), false),
            ("verify-match".into(), true)
        ]
    );

    let () = dev.call("VerifyStop", &()).await.unwrap();
    let () = dev.call("Release", &()).await.unwrap();

    let reqs = fake.requests.lock().unwrap().clone();
    let auth: Vec<_> = reqs.iter().filter(|r| r.starts_with("AUTH:")).collect();
    // The test binary is not a known PAM host, so the service is "fprintd".
    assert_eq!(auth, vec![&format!("AUTH:{}:fprintd:hints", my_name())]);
    let _ = env.dir;
}

#[tokio::test(flavor = "current_thread")]
async fn policy_refusal_is_an_error_not_a_no_match() {
    let Some((tmp, bus, addr, run)) = setup(Some(my_uid())) else {
        return;
    };
    let _fake = start_fake_daemon(&run, 0b1, AuthScript::Lines(vec!["DENY:SERVICE_DISABLED"]));
    let env = start_service(tmp, bus, addr, run);
    let (_c, dev) = client(&env).await;

    let mut statuses = dev.receive_signal("VerifyStatus").await.unwrap();
    let () = dev.call("Claim", &("",)).await.unwrap();
    let () = dev.call("VerifyStart", &("any",)).await.unwrap();
    let msg = tokio::time::timeout(Duration::from_secs(5), statuses.next())
        .await
        .unwrap()
        .unwrap();
    let (result, done): (String, bool) = msg.body().deserialize().unwrap();
    assert_eq!((result.as_str(), done), ("verify-unknown-error", true));
}

#[tokio::test(flavor = "current_thread")]
async fn non_owner_sees_no_prints() {
    // Owner is some other uid.
    let Some((tmp, bus, addr, run)) = setup(Some(my_uid() + 4242)) else {
        return;
    };
    let _fake = start_fake_daemon(&run, 0b1, AuthScript::Hang);
    let env = start_service(tmp, bus, addr, run);
    let (_c, dev) = client(&env).await;

    let e = dev
        .call::<_, _, Vec<String>>("ListEnrolledFingers", &("",))
        .await
        .unwrap_err();
    assert_eq!(err_name(e), "net.reactivated.Fprint.Error.NoEnrolledPrints");

    let () = dev.call("Claim", &("",)).await.unwrap();
    let e = dev
        .call::<_, _, ()>("VerifyStart", &("any",))
        .await
        .unwrap_err();
    assert_eq!(err_name(e), "net.reactivated.Fprint.Error.NoEnrolledPrints");
    // A failed VerifyStart must not leave the device stuck "verifying".
    let e = dev.call::<_, _, ()>("VerifyStop", &()).await.unwrap_err();
    assert_eq!(
        err_name(e),
        "net.reactivated.Fprint.Error.NoActionInProgress"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn verify_stop_cancels_daemon_request() {
    let Some((tmp, bus, addr, run)) = setup(Some(my_uid())) else {
        return;
    };
    let fake = start_fake_daemon(&run, 0b1, AuthScript::Hang);
    let env = start_service(tmp, bus, addr, run);
    let (_c, dev) = client(&env).await;

    let () = dev.call("Claim", &("",)).await.unwrap();
    let () = dev.call("VerifyStart", &("any",)).await.unwrap();
    // A second start while one runs is refused.
    let e = dev
        .call::<_, _, ()>("VerifyStart", &("any",))
        .await
        .unwrap_err();
    assert_eq!(err_name(e), "net.reactivated.Fprint.Error.AlreadyInUse");

    tokio::time::sleep(Duration::from_millis(200)).await;
    let () = dev.call("VerifyStop", &()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), fake.hung_up.notified())
        .await
        .expect("daemon connection was not closed by VerifyStop");
}

#[tokio::test(flavor = "current_thread")]
async fn claim_is_exclusive_and_freed_when_client_leaves() {
    let Some((tmp, bus, addr, run)) = setup(Some(my_uid())) else {
        return;
    };
    let fake = start_fake_daemon(&run, 0b1, AuthScript::Hang);
    let env = start_service(tmp, bus, addr, run);

    let (c1, dev1) = client(&env).await;
    let (_c2, dev2) = client(&env).await;

    let () = dev1.call("Claim", &("",)).await.unwrap();
    let e = dev2.call::<_, _, ()>("Claim", &("",)).await.unwrap_err();
    assert_eq!(err_name(e), "net.reactivated.Fprint.Error.AlreadyInUse");
    // Only the claimer may release.
    let e = dev2.call::<_, _, ()>("Release", &()).await.unwrap_err();
    assert_eq!(err_name(e), "net.reactivated.Fprint.Error.ClaimDevice");

    // Client 1 starts a verify and then vanishes from the bus.
    let () = dev1.call("VerifyStart", &("any",)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(dev1);
    c1.graceful_shutdown().await;

    // Its verify is cancelled at the daemon…
    tokio::time::timeout(Duration::from_secs(5), fake.hung_up.notified())
        .await
        .expect("verify of vanished client was not cancelled");
    // …and the device becomes claimable again.
    let mut ok = false;
    for _ in 0..50 {
        if dev2.call::<_, _, ()>("Claim", &("",)).await.is_ok() {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ok, "claim was not released after the claimer left");
}

#[tokio::test(flavor = "current_thread")]
async fn daemon_down_means_no_prints() {
    // No fake daemon at all: the socket does not exist.
    let Some((tmp, bus, addr, run)) = setup(Some(my_uid())) else {
        return;
    };
    let env = start_service(tmp, bus, addr, run);
    let (_c, dev) = client(&env).await;
    let e = dev
        .call::<_, _, Vec<String>>("ListEnrolledFingers", &("",))
        .await
        .unwrap_err();
    assert_eq!(err_name(e), "net.reactivated.Fprint.Error.NoEnrolledPrints");

    let mgr = zbus::Proxy::new(
        &_c,
        BUS,
        "/net/reactivated/Fprint/Manager",
        "net.reactivated.Fprint.Manager",
    )
    .await
    .unwrap();
    let dev_path: zbus::OwnedObjectPath = mgr.call("GetDefaultDevice", &()).await.unwrap();
    assert_eq!(dev_path.as_str(), DEV);
}

#[tokio::test(flavor = "current_thread")]
async fn cannot_verify_someone_else() {
    // In dev mode our own uid may name another user (as root/admins can in
    // production). The verify must still be refused: the requester (us) is
    // not the user being authenticated, the way another user's `su owner`
    // or `pkexec` would not be. No owner file, so only this check applies.
    let Some((tmp, bus, addr, run)) = setup(None) else {
        return;
    };
    let fake = start_fake_daemon(&run, 0b1, AuthScript::Lines(vec!["OK:AUTHENTICATED"]));
    let env = start_service(tmp, bus, addr, run);
    let (_c, dev) = client(&env).await;

    // `nobody`, never the user running the tests (CI runs them as root, and
    // root verifying root is legitimately allowed).
    let () = dev.call("Claim", &("nobody",)).await.unwrap();
    let e = dev
        .call::<_, _, ()>("VerifyStart", &("any",))
        .await
        .unwrap_err();
    assert_eq!(err_name(e), "net.reactivated.Fprint.Error.PermissionDenied");
    // Not left half-started, and the daemon was never asked.
    let e = dev.call::<_, _, ()>("VerifyStop", &()).await.unwrap_err();
    assert_eq!(
        err_name(e),
        "net.reactivated.Fprint.Error.NoActionInProgress"
    );
    let reqs = fake.requests.lock().unwrap().clone();
    assert!(
        !reqs.iter().any(|r| r.starts_with("AUTH:")),
        "daemon got {reqs:?}"
    );
}
