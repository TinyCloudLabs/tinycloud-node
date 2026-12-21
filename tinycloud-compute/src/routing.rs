//! `pinned-primary` routing.
//!
//! Each binding names one primary host DID: the host it was bound on. The
//! primary runs its calls, and so does any other host that holds the
//! binding's space. A host that neither is the primary nor holds the space
//! forwards the call to the primary without touching its own counters. Each
//! host that runs a call counts it in its own daily counters. The routing
//! mode is a tagged enum with a single variant: a manifest that names any
//! other mode fails to deserialize.

use std::fmt;
use std::str::FromStr;
use std::time::SystemTime;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::binding::AdmittedBinding;
use crate::limits::DailyCallLimit;
use crate::quota::{QuotaDecision, QuotaError, QuotaKey, QuotaLedger, UtcDay};

const MAX_DID_LEN: usize = 512;

/// A node's DID, checked against the `did:<method>:<id>` shape.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeDid(String);

/// A malformed node DID.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("node DID must have the form did:<method>:<id>")]
pub struct NodeDidError;

impl NodeDid {
    /// The DID string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for NodeDid {
    type Err = NodeDidError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() > MAX_DID_LEN {
            return Err(NodeDidError);
        }
        let rest = s.strip_prefix("did:").ok_or(NodeDidError)?;
        let (method, id) = rest.split_once(':').ok_or(NodeDidError)?;
        let method_ok = !method.is_empty()
            && method
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        let id_ok = !id.is_empty()
            && !id.ends_with(':')
            && id.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'%')
            });
        if method_ok && id_ok {
            Ok(NodeDid(s.to_owned()))
        } else {
            Err(NodeDidError)
        }
    }
}

impl fmt::Display for NodeDid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for NodeDid {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for NodeDid {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// The `routing` member of a binding manifest.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ComputeRouting {
    /// One host executes every call and holds the binding's counters.
    PinnedPrimary {
        /// The executing host.
        primary: NodeDid,
    },
}

/// Where a call runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteDecision {
    /// This node is the primary.
    ExecuteLocally,
    /// This node is not the primary but holds the binding's space, so it runs
    /// the call and counts it in its own daily counters.
    ExecuteAsHolder { primary: NodeDid },
    /// Forward the call, unchanged, to the primary.
    Forward { primary: NodeDid },
}

impl ComputeRouting {
    /// The node that executes the binding.
    pub fn primary(&self) -> &NodeDid {
        match self {
            ComputeRouting::PinnedPrimary { primary } => primary,
        }
    }

    /// The route of a call to `local`, which holds the binding's space when
    /// `holds_space` is true: the primary runs it, a host that holds the
    /// space runs it too, and any other host forwards it to the primary.
    pub fn route_call(&self, local: &NodeDid, holds_space: bool) -> RouteDecision {
        match self.route(local) {
            RouteDecision::Forward { primary } if holds_space => {
                RouteDecision::ExecuteAsHolder { primary }
            }
            decision => decision,
        }
    }

    /// Whether `local` is the primary: [`RouteDecision::ExecuteLocally`] or
    /// [`RouteDecision::Forward`], never [`RouteDecision::ExecuteAsHolder`].
    pub fn route(&self, local: &NodeDid) -> RouteDecision {
        let primary = self.primary();
        if primary == local {
            RouteDecision::ExecuteLocally
        } else {
            RouteDecision::Forward {
                primary: primary.clone(),
            }
        }
    }
}

/// The outcome of [`InvocationGate::admit_call`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateDecision {
    /// Counted against every quota; run the call here.
    Execute { day: UtcDay },
    /// Neither the primary nor a holder of the space; nothing was counted.
    Forward { primary: NodeDid },
    /// A quota for today is used up; nothing was counted.
    QuotaExhausted { key: QuotaKey, limit: u64 },
}

/// Routing first, then quota: a node that forwards the call never counts it,
/// and a node that runs it (the primary, or a holder of the space) counts the
/// space, binding and caller quotas in its own ledger in one atomic step.
pub struct InvocationGate<L> {
    local: NodeDid,
    ledger: L,
}

impl<L: QuotaLedger> InvocationGate<L> {
    /// A gate for the node `local`.
    pub fn new(local: NodeDid, ledger: L) -> Self {
        InvocationGate { local, ledger }
    }

    /// The ledger.
    pub fn ledger(&self) -> &L {
        &self.ledger
    }

    /// Decides one call by `principal` at `now`. `space_daily_calls` is the
    /// space's tier limit; the binding's own limit comes from its admitted
    /// limits; `principal_daily_calls` caps a single caller (pass
    /// [`DailyCallLimit::Unlimited`] when the capability sets no cap).
    /// `holds_space` says whether this node holds the binding's space.
    pub fn admit_call(
        &self,
        binding: &AdmittedBinding,
        principal: &str,
        space_daily_calls: DailyCallLimit,
        principal_daily_calls: DailyCallLimit,
        holds_space: bool,
        now: SystemTime,
    ) -> Result<GateDecision, QuotaError> {
        if let RouteDecision::Forward { primary } =
            binding.routing().route_call(&self.local, holds_space)
        {
            return Ok(GateDecision::Forward { primary });
        }
        let day = UtcDay::from_system_time(now);
        let space = binding.space();
        let binding_id = binding.binding_id();
        let keys = [
            (QuotaKey::space(space), space_daily_calls),
            (
                QuotaKey::binding(space, binding_id),
                binding.limits().daily_calls,
            ),
            (
                QuotaKey::principal(space, binding_id, principal),
                principal_daily_calls,
            ),
        ];
        Ok(match self.ledger.try_consume_all(day, &keys)? {
            QuotaDecision::Granted => GateDecision::Execute { day },
            QuotaDecision::Exhausted { key, limit } => GateDecision::QuotaExhausted { key, limit },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binding::tests::admitted_free_binding;
    use crate::quota::MemoryQuotaLedger;
    use serde_json::json;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn did_shape() {
        for ok in [
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "did:web:node.tinycloud.xyz",
            "did:web:localhost%3A8000:node",
        ] {
            ok.parse::<NodeDid>().unwrap();
        }
        for bad in [
            "",
            "did:",
            "did:key",
            "did:key:",
            "did:Key:z",
            "key:z",
            "did:web:a b",
            "did:web:a:",
        ] {
            assert_eq!(bad.parse::<NodeDid>(), Err(NodeDidError), "{bad}");
        }
        assert!(format!("did:web:{}", "a".repeat(600))
            .parse::<NodeDid>()
            .is_err());
    }

    #[test]
    fn manifest_routing_only_accepts_pinned_primary() {
        let r: ComputeRouting = serde_json::from_value(json!({
            "mode": "pinned-primary",
            "primary": "did:web:node-a.example"
        }))
        .unwrap();
        assert_eq!(r.primary().as_str(), "did:web:node-a.example");
        assert_eq!(
            serde_json::to_value(&r).unwrap(),
            json!({"mode":"pinned-primary","primary":"did:web:node-a.example"})
        );
        for bad in [
            json!({"mode":"split-budget","primary":"did:web:a.example"}),
            json!({"mode":"split-budget","shares":{"did:web:a.example":500}}),
            json!({"mode":"pinned-primary"}),
            json!({"mode":"pinned-primary","primary":"not-a-did"}),
            json!({"mode":"pinned-primary","primary":"did:web:a.example","fallback":"did:web:b.example"}),
            json!({"primary":"did:web:a.example"}),
        ] {
            assert!(
                serde_json::from_value::<ComputeRouting>(bad.clone()).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn route_from_each_node() {
        let a: NodeDid = "did:web:node-a.example".parse().unwrap();
        let b: NodeDid = "did:web:node-b.example".parse().unwrap();
        let r = ComputeRouting::PinnedPrimary { primary: a.clone() };
        assert_eq!(r.route(&a), RouteDecision::ExecuteLocally);
        assert_eq!(r.route(&b), RouteDecision::Forward { primary: a.clone() });
        assert_eq!(r.route_call(&a, false), RouteDecision::ExecuteLocally);
        assert_eq!(r.route_call(&a, true), RouteDecision::ExecuteLocally);
        assert_eq!(
            r.route_call(&b, true),
            RouteDecision::ExecuteAsHolder { primary: a.clone() }
        );
        assert_eq!(
            r.route_call(&b, false),
            RouteDecision::Forward { primary: a }
        );
    }

    #[test]
    fn a_holder_of_the_space_runs_calls_and_counts_them_itself() {
        let a: NodeDid = "did:web:node-a.example".parse().unwrap();
        let b: NodeDid = "did:web:node-b.example".parse().unwrap();
        let binding = admitted_free_binding(&a, 2);
        let gate_a = InvocationGate::new(a, MemoryQuotaLedger::default());
        let gate_b = InvocationGate::new(b, MemoryQuotaLedger::default());
        let now = UNIX_EPOCH + Duration::from_secs(20_000 * 86_400 + 5);
        let day = UtcDay::from_system_time(now);
        let space_limit = DailyCallLimit::Limited(1_000);
        let bkey = QuotaKey::binding(binding.space(), binding.binding_id());
        let call = |gate: &InvocationGate<MemoryQuotaLedger>| {
            gate.admit_call(
                &binding,
                "did:key:caller",
                space_limit,
                DailyCallLimit::Unlimited,
                true,
                now,
            )
            .unwrap()
        };

        // Each host applies the binding's limit to the calls it runs.
        for _ in 0..2 {
            assert_eq!(call(&gate_b), GateDecision::Execute { day });
            assert_eq!(call(&gate_a), GateDecision::Execute { day });
        }
        assert_eq!(
            call(&gate_b),
            GateDecision::QuotaExhausted {
                key: bkey.clone(),
                limit: 2
            }
        );
        assert_eq!(gate_a.ledger().used(day, &bkey).unwrap(), 2);
        assert_eq!(gate_b.ledger().used(day, &bkey).unwrap(), 2);
    }

    #[test]
    fn only_the_primary_counts_calls_and_the_daily_cap_is_exact() {
        let a: NodeDid = "did:web:node-a.example".parse().unwrap();
        let b: NodeDid = "did:web:node-b.example".parse().unwrap();
        let binding = admitted_free_binding(&a, 3);
        let gate_a = InvocationGate::new(a.clone(), MemoryQuotaLedger::default());
        let gate_b = InvocationGate::new(b, MemoryQuotaLedger::default());
        let now = UNIX_EPOCH + Duration::from_secs(20_000 * 86_400 + 5);
        let day = UtcDay::from_system_time(now);
        let space_limit = DailyCallLimit::Limited(1_000);

        for _ in 0..10 {
            assert_eq!(
                gate_b
                    .admit_call(
                        &binding,
                        "did:key:caller",
                        space_limit,
                        DailyCallLimit::Unlimited,
                        false,
                        now
                    )
                    .unwrap(),
                GateDecision::Forward { primary: a.clone() }
            );
        }
        let bkey = QuotaKey::binding(binding.space(), binding.binding_id());
        assert_eq!(gate_b.ledger().used(day, &bkey).unwrap(), 0);

        for _ in 0..3 {
            assert_eq!(
                gate_a
                    .admit_call(
                        &binding,
                        "did:key:caller",
                        space_limit,
                        DailyCallLimit::Unlimited,
                        false,
                        now
                    )
                    .unwrap(),
                GateDecision::Execute { day }
            );
        }
        assert_eq!(
            gate_a
                .admit_call(
                    &binding,
                    "did:key:caller",
                    space_limit,
                    DailyCallLimit::Unlimited,
                    false,
                    now
                )
                .unwrap(),
            GateDecision::QuotaExhausted {
                key: bkey.clone(),
                limit: 3
            }
        );
        assert_eq!(gate_a.ledger().used(day, &bkey).unwrap(), 3);
        // A refused call is not counted against the space either.
        assert_eq!(
            gate_a
                .ledger()
                .used(day, &QuotaKey::space(binding.space()))
                .unwrap(),
            3
        );
        // The next UTC day starts from zero.
        let tomorrow = now + Duration::from_secs(86_400);
        assert!(matches!(
            gate_a
                .admit_call(
                    &binding,
                    "did:key:caller",
                    space_limit,
                    DailyCallLimit::Unlimited,
                    false,
                    tomorrow
                )
                .unwrap(),
            GateDecision::Execute { .. }
        ));
    }

    #[test]
    fn per_caller_cap() {
        let a: NodeDid = "did:web:node-a.example".parse().unwrap();
        let binding = admitted_free_binding(&a, 100);
        let gate = InvocationGate::new(a, MemoryQuotaLedger::default());
        let now = SystemTime::now();
        let one = DailyCallLimit::Limited(1);
        let space = DailyCallLimit::Limited(1_000);
        assert!(matches!(
            gate.admit_call(&binding, "did:key:alice", space, one, false, now)
                .unwrap(),
            GateDecision::Execute { .. }
        ));
        assert!(matches!(
            gate.admit_call(&binding, "did:key:alice", space, one, false, now)
                .unwrap(),
            GateDecision::QuotaExhausted { limit: 1, .. }
        ));
        assert!(matches!(
            gate.admit_call(&binding, "did:key:bob", space, one, false, now)
                .unwrap(),
            GateDecision::Execute { .. }
        ));
    }
}
