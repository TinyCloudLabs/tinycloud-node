use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::cmp::Ordering;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum future physical-clock offset accepted from a peer HLC stamp (10 seconds).
pub const MAX_FUTURE_DRIFT_MS: i64 = 10_000;

/// Deterministic total-order Hybrid Logical Clock stamp `(l, c, h)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HlcStamp {
    pub l: i64,
    pub c: u32,
    #[serde(with = "hex_bytes_32")]
    pub h: [u8; 32],
}

impl HlcStamp {
    /// Convert to `(stamp_l, stamp_c, stamp_h)` columns for database persistence.
    pub fn to_db_tuple(&self) -> (i64, i32, Vec<u8>) {
        (
            self.l,
            i32::try_from(self.c).unwrap_or(i32::MAX),
            self.h.to_vec(),
        )
    }

    /// Reconstruct from nullable database columns.
    pub fn from_db_cols(l: Option<i64>, c: Option<i32>, h: Option<&[u8]>) -> Option<Self> {
        let l = l?;
        let c = u32::try_from(c?).ok()?;
        let h_bytes = h?;
        let h: [u8; 32] = h_bytes.try_into().ok()?;
        Some(Self { l, c, h })
    }

    /// Hex-encoded 32-byte tiebreaker hash.
    pub fn h_hex(&self) -> String {
        hex::encode(self.h)
    }
}

impl Ord for HlcStamp {
    fn cmp(&self, other: &Self) -> Ordering {
        self.l
            .cmp(&other.l)
            .then_with(|| self.c.cmp(&other.c))
            .then_with(|| self.h.cmp(&other.h))
    }
}

impl PartialOrd for HlcStamp {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

mod hex_bytes_32 {
    use super::*;

    pub fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let decoded = hex::decode(s.as_bytes()).map_err(de::Error::custom)?;
        decoded.try_into().map_err(|v: Vec<u8>| {
            de::Error::invalid_length(v.len(), &"32 bytes (64 hex characters)")
        })
    }
}

/// Error returned when a remote stamp exceeds [`MAX_FUTURE_DRIFT_MS`] ahead of local wall clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "remote HLC timestamp {remote_l} exceeds local clock {now_ms} by more than {max_drift_ms} ms"
)]
pub struct HlcDriftError {
    pub remote_l: i64,
    pub now_ms: i64,
    pub max_drift_ms: i64,
}

/// Process-local Hybrid Logical Clock safe for concurrent commits.
#[derive(Debug, Default)]
pub struct HlcClock {
    state: Mutex<(i64, u32)>,
}

impl HlcClock {
    /// Create a fresh clock initialized at `(0, 0)`.
    pub fn new() -> Self {
        Self {
            state: Mutex::new((0, 0)),
        }
    }

    /// Create a clock seeded from persisted `(l, c)` state.
    pub fn with_initial(l: i64, c: u32) -> Self {
        Self {
            state: Mutex::new((l, c)),
        }
    }

    /// Read the current `(l, c)` pair without advancing the clock.
    pub fn peek(&self) -> (i64, u32) {
        *self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Advance the clock for a new local event and return its stamp.
    pub fn tick(&self, now_ms: i64, entry_hash: [u8; 32]) -> HlcStamp {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (prev_l, prev_c) = *guard;
        let (l, c) = if now_ms > prev_l {
            (now_ms, 0)
        } else if let Some(next_c) = prev_c.checked_add(1) {
            (prev_l, next_c)
        } else {
            (prev_l.saturating_add(1), 0)
        };
        *guard = (l, c);
        HlcStamp {
            l,
            c,
            h: entry_hash,
        }
    }

    /// Incorporate a peer's `(remote_l, remote_c)` unless it exceeds `MAX_FUTURE_DRIFT_MS`.
    pub fn merge(&self, now_ms: i64, remote_l: i64, remote_c: u32) -> Result<(), HlcDriftError> {
        if remote_l > now_ms.saturating_add(MAX_FUTURE_DRIFT_MS) {
            return Err(HlcDriftError {
                remote_l,
                now_ms,
                max_drift_ms: MAX_FUTURE_DRIFT_MS,
            });
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (prev_l, prev_c) = *guard;
        let next_l = now_ms.max(prev_l).max(remote_l);
        let (l, c) = if next_l == prev_l && next_l == remote_l {
            increment_or_advance(next_l, prev_c.max(remote_c))
        } else if next_l == prev_l {
            increment_or_advance(next_l, prev_c)
        } else if next_l == remote_l {
            increment_or_advance(next_l, remote_c)
        } else {
            (next_l, 0)
        };
        *guard = (l, c);
        Ok(())
    }

    /// Advance `(l, c)` directly from a previously persisted `(l, c)` stamp without clock checks.
    pub fn seed_at_least(&self, l: i64, c: u32) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if (l, c) > *guard {
            *guard = (l, c);
        }
    }
}

fn increment_or_advance(l: i64, c: u32) -> (i64, u32) {
    if let Some(next_c) = c.checked_add(1) {
        (l, next_c)
    } else {
        (l.saturating_add(1), 0)
    }
}

/// Current Unix wall-clock time in milliseconds.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotonic_tick_and_counter_increment() {
        let clock = HlcClock::new();
        let h1 = [0x11; 32];
        let h2 = [0x22; 32];
        let h3 = [0x33; 32];

        let s1 = clock.tick(1_000, h1);
        assert_eq!(
            s1,
            HlcStamp {
                l: 1_000,
                c: 0,
                h: h1
            }
        );

        // Same wall time bumps counter.
        let s2 = clock.tick(1_000, h2);
        assert_eq!(
            s2,
            HlcStamp {
                l: 1_000,
                c: 1,
                h: h2
            }
        );

        // Regressing wall time keeps logical component and bumps counter.
        let s3 = clock.tick(900, h3);
        assert_eq!(
            s3,
            HlcStamp {
                l: 1_000,
                c: 2,
                h: h3
            }
        );
        assert!(s1 < s2 && s2 < s3);

        // Advancing wall time resets counter to 0.
        let s4 = clock.tick(1_005, h1);
        assert_eq!(
            s4,
            HlcStamp {
                l: 1_005,
                c: 0,
                h: h1
            }
        );
        assert!(s3 < s4);
    }

    #[test]
    fn peer_merge_advances_clock() {
        let clock = HlcClock::new();
        let _ = clock.tick(1_000, [0x01; 32]);

        // Remote within MAX_FUTURE_DRIFT_MS advances local clock.
        clock.merge(1_000, 5_000, 7).expect("within drift bound");
        let after = clock.tick(1_000, [0x02; 32]);
        assert_eq!(after.l, 5_000);
        assert!(after.c > 7);

        // Tie on remote_l & prev_l merges max counter + 1.
        clock.merge(1_000, 5_000, 20).expect("same logical ms");
        let after_tie = clock.tick(1_000, [0x03; 32]);
        assert_eq!(after_tie.l, 5_000);
        assert!(after_tie.c > 20);
    }

    #[test]
    fn drift_rejection_leaves_clock_unchanged() {
        let clock = HlcClock::new();
        let base = clock.tick(10_000, [0xaa; 32]);
        assert_eq!(base.l, 10_000);
        assert_eq!(base.c, 0);

        // Exactly +MAX_FUTURE_DRIFT_MS is allowed.
        clock
            .merge(10_000, 10_000 + MAX_FUTURE_DRIFT_MS, 2)
            .expect("boundary drift accepted");
        assert_eq!(clock.peek().0, 20_000);

        // +MAX_FUTURE_DRIFT_MS + 1 is rejected and does not mutate state.
        let before = clock.peek();
        let err = clock
            .merge(10_000, 10_000 + MAX_FUTURE_DRIFT_MS + 1, 99)
            .expect_err("beyond MAX_FUTURE_DRIFT_MS must fail");
        assert_eq!(err.remote_l, 20_001);
        assert_eq!(err.now_ms, 10_000);
        assert_eq!(err.max_drift_ms, MAX_FUTURE_DRIFT_MS);
        assert_eq!(clock.peek(), before);
    }

    #[test]
    fn hash_tiebreak_order_and_json_roundtrip() {
        let a = HlcStamp {
            l: 42,
            c: 3,
            h: [0x01; 32],
        };
        let b = HlcStamp {
            l: 42,
            c: 3,
            h: [0x02; 32],
        };
        let c = HlcStamp {
            l: 42,
            c: 4,
            h: [0x00; 32],
        };
        let d = HlcStamp {
            l: 43,
            c: 0,
            h: [0x00; 32],
        };
        assert!(a < b && b < c && c < d);

        let json = serde_json::to_value(a).expect("serialize");
        assert_eq!(json["l"], 42);
        assert_eq!(json["c"], 3);
        let h_str = json["h"].as_str().expect("hex string");
        assert_eq!(h_str.len(), 64);
        assert_eq!(h_str, "01".repeat(32));

        let roundtrip: HlcStamp = serde_json::from_value(json).expect("deserialize");
        assert_eq!(roundtrip, a);
    }
}
