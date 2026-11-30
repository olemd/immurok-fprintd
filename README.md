# immurok-fprintd

Use the [immurok](https://github.com/immurok/app-linux-rs) BLE fingerprint key
through the standard **fprintd** D-Bus API (`net.reactivated.Fprint`), so that
`pam_fprintd`, GDM's fingerprint login, GNOME Settings and `fprintd-verify`
work with it.

It is a small standalone service. It does not link to or build against the
immurok companion app; it talks to the running `immurok-daemon` over its Unix
socket, the same way the app's own PAM module does.

## Status

| fprintd call | Status |
|---|---|
| `Manager.GetDevices` / `GetDefaultDevice` | done |
| `ListEnrolledFingers` | done |
| `Claim` / `Release` (released automatically if the client leaves the bus) | done |
| `VerifyStart` / `VerifyStop` | done |
| `EnrollStart` / `EnrollStop` | not yet: enroll in the immurok app |
| `DeleteEnrolledFinger(s)` | not yet: delete in the immurok app |

Tested against a fake daemon (`cargo test`), and on real hardware: listing
prints and `fprintd-verify` work with immurok 0.9.4 on Debian (installed
from the .deb). `pam_fprintd` (sudo, GDM) not yet tried.

## How it works

- **Verify** is sent to the daemon as `AUTH:<user>:<service>`, the request
  `pam_immurok` uses. The daemon's own rules therefore still apply: only the
  device owner can authenticate, the toggles on the immurok *Features* page
  (sudo / polkit / screen unlock) are respected, and pre-auth windows work.
  The fingerprint is matched on the device; this service only relays the
  verdict.
- **Which PAM service is asking** is not part of fprintd's API, and it
  matters: the daemon skips the touch for some services for a few seconds
  (after a fingerprint screen unlock, or after an `imk run --agent`
  approval). So it is only taken from things a caller cannot choose. The
  caller must be root, and its real executable (`/proc/<pid>/exe`, not the
  process name) must be one of a fixed list: `/usr/bin/sudo` → `sudo`,
  polkit's `polkit-agent-helper-1` → `polkit-1`, gdm's
  `gdm-session-worker` → `gdm-fingerprint`. Everything else, including su,
  login and screen lockers, gets `fprintd`. That is in no touch-free window,
  and the daemon files it under its sudo toggle.
- **Only the person who asked can be verified.** The daemon checks that a
  request is *for* the device owner, not who *asked*. So without this,
  another local user's `su <owner>`, or a `pkexec` with the owner picked as
  admin, could be approved by the owner's next touch. A verify is only
  forwarded when the user who started the PAM conversation is the user
  being authenticated. For sudo, su and other root PAM hosts that is the
  host's real uid. For polkit's socket-activated helper it is the polkit
  agent at the other end of the helper's stdin, read with `pidfd_getfd` and
  `SO_PEERCRED` (the drop-in allows that one syscall). gdm's session worker
  counts as someone at the greeter. Anything else, including root-run hosts
  like sshd or login(1), and `sudo fprintd-verify <user>`, is refused, and
  PAM falls back to the password.
- **Finger names**: the device has five unnamed slots. Enrolled slots are
  reported under names from `/var/lib/immurok-fprintd/fingers.json`, or
  under default names (right index, left index, …) when the file has none.
  The device accepts any enrolled finger, whatever name was asked for.
- **Retries**: the daemon's `RETRY:<n>` progress lines become
  `verify-retry-scan`. Policy refusals (not the owner, service switched off,
  busy) become `verify-unknown-error`, so `pam_fprintd` falls back to the
  password instead of retrying.
- **Trust**: the service runs as root and acts on the daemon's answer, so
  before connecting it checks that `/run/immurok` is a real directory owned
  by root or `immurok` and not writable by group/other. It also checks that
  the socket's peer is root or `immurok`. Only a final line starting with
  `OK` counts as a match.
- **polkit** uses fprintd's own action ids, so distribution defaults and
  local rules apply as before.

## Compatibility with immurok-daemon

This service depends on the daemon's **internal, unversioned** socket protocol
and on one of its state files. Upstream can change either without notice. If
that happens, nothing fails at build time: fingerprint verification stops
working and PAM falls back to the password. Check this list after upgrading
immurok.

Written and checked against **immurok 0.9.4** (app-linux-rs commit `72247ff`).

What it relies on:

| Interface | Used for |
|---|---|
| socket `/run/immurok/pam.sock`, directory owned by root/`immurok`, not group/world-writable | everything |
| one request per connection, `\n`-terminated; reply `OK:…` / `DENY:…` / `ERROR:…` | everything |
| `FP:LIST` → `OK:<bitmap>` (bit n = slot n; slots 0–4 authenticate, 5 = host switch) | `ListEnrolledFingers` |
| `AUTH:<user>:<service>:hints` → optional `RETRY:<n>` lines, then the final line; closing the socket cancels | `VerifyStart` / `VerifyStop` |
| `DENY:FP_DENIED`, `DENY:TIMEOUT` = no match; `DENY:NOT_CONNECTED` = device away | result mapping |
| root may send any request (the daemon's `authorize()` lets uid 0 through) | running as root |
| `/var/lib/immurok/owner` holds the owner's uid | hiding prints from other users |

`RETRY` lines come from the `pam_immurok` protocol. The 0.9.4 daemon does not
send them yet, so for now a wrong finger usually just ends in `DENY:FP_DENIED`.

## Install

### Debian / Ubuntu package

```bash
scripts/build-deb.sh          # release build in a debian:12 container (rootless podman) → dist/
# or, quicker, on this machine:  cargo deb --locked --output dist/
sudo apt install ./dist/immurok-fprintd_<version>-1_amd64.deb

fprintd-list "$USER"
fprintd-verify
```

The package needs `fprintd`, recommends `immurok` and `libpam-fprintd`, and
installs:

- `/usr/libexec/immurok-fprintd`
- `/usr/lib/systemd/system/fprintd.service.d/immurok-fprintd.conf`, which
  makes `fprintd.service` run immurok-fprintd. Installing restarts a running
  fprintd; removing the package reloads systemd and the real fprintd is back.

Do not run a built-in reader at the same time: the drop-in replaces fprintd
entirely. The package never edits `/etc/pam.d`. Enable `pam_fprintd` yourself
(`sudo pam-auth-update`) for the services you want, and remove `pam_immurok`
from those services: the two modules are not meant to be stacked.

### Manual

```bash
cargo build --release
sudo install -m 0755 target/release/immurok-fprintd /usr/libexec/immurok-fprintd
sudo install -D -m 0644 packaging/fprintd.service.d/immurok.conf \
    /etc/systemd/system/fprintd.service.d/immurok.conf
sudo systemctl daemon-reload && sudo systemctl restart fprintd
```

To undo: `sudo rm /etc/systemd/system/fprintd.service.d/immurok.conf && sudo systemctl daemon-reload && sudo systemctl restart fprintd`.

## Development

```bash
cargo test                       # unit tests + end-to-end tests (need dbus-daemon)
immurok-fprintd --session \      # session bus, relaxed checks: development only
    --socket-dir DIR --owner-file FILE --state-dir DIR
```

`--session` mode skips polkit for callers running as your own uid and accepts
a socket directory you own. Never use it for real authentication.

## Releasing

1. Bump `version` in `Cargo.toml` and add a matching entry at the top of
   `debian/changelog`. Its bullet points become the release notes.
2. `git tag v<version> && git push origin v<version>`

The *Release* workflow tests and builds amd64 and arm64 packages in
`debian:12`, installs each one in Debian 12, Debian 13 and Ubuntu 24.04, and
attaches the `.deb`s and `SHA256SUMS` to a GitHub release. Running it by hand
(Actions → Release → Run workflow) builds and verifies without publishing.

## License

[Apache License 2.0](LICENSE), the same as the immurok Linux companion app.
