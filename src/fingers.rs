//! fprintd finger names ↔ immurok device slots.
//!
//! The immurok device stores up to five authentication prints in anonymous
//! slots 0–4 (slot 5 is the host-switch finger and is never exposed here).
//! fprintd clients think in named fingers, so we keep a small map, persisted
//! as JSON in our state directory: `{"slots": {"0": "right-index-finger"}}`.
//!
//! A slot that is enrolled on the device but has no (valid) entry in the map
//! — e.g. it was enrolled from the immurok app — still shows up, under the
//! first default name nobody else uses. That way GNOME Settings and
//! `fprintd-list` see every print the device will accept.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// The finger names fprintd's API defines ("any" is only valid for verify).
pub const FINGER_NAMES: [&str; 10] = [
    "left-thumb",
    "left-index-finger",
    "left-middle-finger",
    "left-ring-finger",
    "left-little-finger",
    "right-thumb",
    "right-index-finger",
    "right-middle-finger",
    "right-ring-finger",
    "right-little-finger",
];

/// Names handed to unmapped slots, most likely finger first.
const DEFAULT_ORDER: [&str; 10] = [
    "right-index-finger",
    "left-index-finger",
    "right-thumb",
    "left-thumb",
    "right-middle-finger",
    "left-middle-finger",
    "right-ring-finger",
    "left-ring-finger",
    "right-little-finger",
    "left-little-finger",
];

/// Authentication slots on the device (0..AUTH_SLOTS).
pub const AUTH_SLOTS: u8 = 5;

pub fn is_valid_finger(name: &str) -> bool {
    FINGER_NAMES.contains(&name)
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FingerMap {
    #[serde(default)]
    pub slots: BTreeMap<u8, String>,
}

impl FingerMap {
    /// Load the map; a missing or unreadable file is an empty map (every
    /// enrolled slot then gets a default name).
    pub fn load(path: &Path) -> FingerMap {
        match std::fs::read_to_string(path) {
            Ok(s) => serde_json::from_str(&s).unwrap_or_else(|e| {
                tracing::warn!("ignoring unreadable finger map {}: {e}", path.display());
                FingerMap::default()
            }),
            Err(_) => FingerMap::default(),
        }
    }

    /// Enrolled slots of `bitmap`, each with the finger name to report.
    ///
    /// Mapped names win if they are valid and not already claimed by a lower
    /// slot; everything else gets the first unused default name.
    pub fn resolve(&self, bitmap: u8) -> Vec<(u8, &'static str)> {
        let enrolled: Vec<u8> = (0..AUTH_SLOTS).filter(|s| bitmap & (1 << s) != 0).collect();
        let mut used: Vec<&'static str> = Vec::new();
        let mut out: Vec<(u8, Option<&'static str>)> = Vec::new();

        for &slot in &enrolled {
            let mapped = self
                .slots
                .get(&slot)
                .and_then(|n| FINGER_NAMES.iter().copied().find(|f| f == n))
                .filter(|f| !used.contains(f));
            if let Some(f) = mapped {
                used.push(f);
            }
            out.push((slot, mapped));
        }
        out.into_iter()
            .map(|(slot, name)| {
                let name = name.unwrap_or_else(|| {
                    let f = DEFAULT_ORDER
                        .iter()
                        .copied()
                        .find(|f| !used.contains(f))
                        .expect("5 slots never exhaust 10 names");
                    used.push(f);
                    f
                });
                (slot, name)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(entries: &[(u8, &str)]) -> FingerMap {
        FingerMap {
            slots: entries.iter().map(|(s, n)| (*s, n.to_string())).collect(),
        }
    }

    #[test]
    fn unmapped_slots_get_defaults() {
        let m = FingerMap::default();
        assert_eq!(
            m.resolve(0b00101),
            vec![(0, "right-index-finger"), (2, "left-index-finger")]
        );
        assert!(m.resolve(0).is_empty());
    }

    #[test]
    fn switch_slot_is_never_exposed() {
        let m = FingerMap::default();
        assert_eq!(m.resolve(0b100000), vec![]);
    }

    #[test]
    fn mapped_names_win_and_defaults_avoid_them() {
        let m = map(&[(1, "right-index-finger")]);
        assert_eq!(
            m.resolve(0b011),
            vec![(0, "left-index-finger"), (1, "right-index-finger")]
        );
    }

    #[test]
    fn stale_invalid_and_duplicate_entries_are_ignored() {
        // slot 3 not enrolled (stale), slot 1 invalid, slot 2 duplicates slot 0.
        let m = map(&[
            (0, "left-thumb"),
            (1, "pinky"),
            (2, "left-thumb"),
            (3, "right-thumb"),
        ]);
        assert_eq!(
            m.resolve(0b0111),
            vec![
                (0, "left-thumb"),
                (1, "right-index-finger"),
                (2, "left-index-finger")
            ]
        );
    }

    #[test]
    fn loads_json_and_tolerates_garbage() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("fingers.json");
        assert_eq!(FingerMap::load(&p), FingerMap::default());
        std::fs::write(&p, r#"{"slots":{"4":"left-thumb"}}"#).unwrap();
        assert_eq!(FingerMap::load(&p), map(&[(4, "left-thumb")]));
        std::fs::write(&p, "not json").unwrap();
        assert_eq!(FingerMap::load(&p), FingerMap::default());
    }
}
