use sea_orm::DbErr;
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::cmp::Ordering;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum future physical-clock offset accepted from a peer HLC stamp (10 seconds).
pub const MAX_FUTURE_DRIFT_MS: i64 = 10_000;

/// Largest HLC counter; the `stamp_c` columns are signed 32-bit integers.
pub const MAX_COUNTER: u32 = i32::MAX as u32;

/// Largest counter [`HlcClock`] hands out before it moves to the next
/// millisecond. Below [`MAX_COUNTER`], to leave headroom for later stamps.
const MAX_CLOCK_COUNTER: u32 = 1 << 30;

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
    /// A counter above [`MAX_COUNTER`] is an error.
    pub fn to_db_tuple(&self) -> Result<(i64, i32, Vec<u8>), DbErr> {
        let c = i32::try_from(self.c)
            .map_err(|_| DbErr::Custom(format!("HLC counter {} is out of range", self.c)))?;
        Ok((self.l, c, self.h.to_vec()))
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

/// Why [`HlcClock::merge`] refused a remote stamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HlcMergeError {
    /// The stamp is more than [`MAX_FUTURE_DRIFT_MS`] ahead of the local wall clock.
    #[error(
        "remote HLC timestamp {remote_l} exceeds local clock {now_ms} by more than {max_drift_ms} ms"
    )]
    Drift {
        remote_l: i64,
        now_ms: i64,
        max_drift_ms: i64,
    },
    /// The counter is above [`MAX_COUNTER`].
    #[error("remote HLC counter {remote_c} is out of range")]
    CounterOutOfRange { remote_c: u32 },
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
        } else {
            increment_or_advance(prev_l, prev_c)
        };
        *guard = (l, c);
        HlcStamp {
            l,
            c,
            h: entry_hash,
        }
    }

    /// Incorporate a peer's `(remote_l, remote_c)` unless it exceeds
    /// `MAX_FUTURE_DRIFT_MS` or `MAX_COUNTER`.
    pub fn merge(&self, now_ms: i64, remote_l: i64, remote_c: u32) -> Result<(), HlcMergeError> {
        if remote_c > MAX_COUNTER {
            return Err(HlcMergeError::CounterOutOfRange { remote_c });
        }
        if remote_l > now_ms.saturating_add(MAX_FUTURE_DRIFT_MS) {
            return Err(HlcMergeError::Drift {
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
    if c < MAX_CLOCK_COUNTER {
        (l, c + 1)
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
        assert_eq!(
            err,
            HlcMergeError::Drift {
                remote_l: 20_001,
                now_ms: 10_000,
                max_drift_ms: MAX_FUTURE_DRIFT_MS,
            }
        );
        assert_eq!(clock.peek(), before);
    }

    /// Whatever counter the clock starts from, its stamps keep increasing and
    /// their counters stay within the limit.
    #[test]
    fn local_ticks_move_to_the_next_millisecond_at_the_counter_limit() {
        for start in [
            MAX_CLOCK_COUNTER - 1,
            MAX_CLOCK_COUNTER,
            MAX_COUNTER - 1,
            MAX_COUNTER,
            u32::MAX,
        ] {
            let clock = HlcClock::new();
            clock.seed_at_least(5_000, start);
            let mut last = (5_000, start);
            for _ in 0..4 {
                let stamp = clock.tick(4_000, [0x01; 32]);
                assert!((stamp.l, stamp.c) > last, "{stamp:?} after {last:?}");
                assert!(stamp.c <= MAX_CLOCK_COUNTER);
                last = (stamp.l, stamp.c);
            }
            assert_eq!(last.0, 5_001, "started at counter {start}");
        }
    }

    #[test]
    fn merge_takes_the_largest_counter_and_refuses_one_above_it() {
        let clock = HlcClock::new();
        let _ = clock.tick(1_000, [0x01; 32]);
        let before = clock.peek();
        for remote_c in [MAX_COUNTER + 1, u32::MAX] {
            assert_eq!(
                clock.merge(1_000, 5_000, remote_c),
                Err(HlcMergeError::CounterOutOfRange { remote_c })
            );
            assert_eq!(clock.peek(), before);
        }

        clock.merge(1_000, 5_000, MAX_COUNTER).unwrap();
        let after = clock.tick(1_000, [0x02; 32]);
        assert!((after.l, after.c) > (5_000, MAX_COUNTER));
        assert!(after.c <= MAX_CLOCK_COUNTER);
    }

    #[test]
    fn a_stamp_converts_to_columns_up_to_the_largest_counter() {
        let stamp = |c| HlcStamp {
            l: 7,
            c,
            h: [0x03; 32],
        };
        let (l, c, h) = stamp(MAX_COUNTER).to_db_tuple().unwrap();
        assert_eq!(
            HlcStamp::from_db_cols(Some(l), Some(c), Some(&h)),
            Some(stamp(MAX_COUNTER))
        );
        assert!(stamp(MAX_COUNTER + 1).to_db_tuple().is_err());
        assert!(stamp(u32::MAX).to_db_tuple().is_err());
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
