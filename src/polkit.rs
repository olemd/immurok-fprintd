//! polkit checks, using the action ids fprintd's own package installs
//! (`net.reactivated.fprint.device.{verify,enroll,setusername}`), so the
//! distribution's defaults and any local rules keep applying unchanged.

use std::collections::HashMap;

use zbus::Variant as Value;

pub const ACTION_VERIFY: &str = "net.reactivated.fprint.device.verify";
pub const ACTION_ENROLL: &str = "net.reactivated.fprint.device.enroll";
pub const ACTION_SETUSERNAME: &str = "net.reactivated.fprint.device.setusername";

/// AllowUserInteraction: let an agent prompt (e.g. enroll is auth_self_keep).
const FLAG_ALLOW_INTERACTION: u32 = 1;

#[zbus::proxy(
    interface = "org.freedesktop.PolicyKit1.Authority",
    default_service = "org.freedesktop.PolicyKit1",
    default_path = "/org/freedesktop/PolicyKit1/Authority"
)]
trait Authority {
    fn check_authorization(
        &self,
        subject: &(&str, HashMap<&str, Value<'_>>),
        action_id: &str,
        details: HashMap<&str, &str>,
        flags: u32,
        cancellation_id: &str,
    ) -> zbus::Result<(bool, bool, HashMap<String, String>)>;
}

/// Is the D-Bus client `sender` allowed `action`? Fails closed: any error
/// talking to polkit is a "no".
pub async fn is_authorized(conn: &zbus::Connection, sender: &str, action: &str) -> bool {
    let proxy = match AuthorityProxy::new(conn).await {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!("polkit unavailable, denying {action}: {e}");
            return false;
        }
    };
    let mut details = HashMap::new();
    details.insert("name", Value::from(sender));
    let subject = ("system-bus-name", details);
    match proxy
        .check_authorization(&subject, action, HashMap::new(), FLAG_ALLOW_INTERACTION, "")
        .await
    {
        Ok((authorized, _challenge, _)) => authorized,
        Err(e) => {
            tracing::warn!("polkit check for {action} failed, denying: {e}");
            false
        }
    }
}
