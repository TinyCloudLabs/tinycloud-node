//! An optional node-wide limit on NEW space creation (TC-4519).
//!
//! A wave of new accounts creates many spaces at once; each new account opens
//! SQL databases and fills the capability-database pool for every existing
//! space. When enabled, a `/delegate` that would create spaces takes one token
//! per NEW space from a single node-wide bucket and is answered
//! `429 space_creation_rate_limited` when the bucket is empty, before anything is written.
//!
//! Only a hosting capability (`tinycloud.space/host` on a bare space resource)
//! whose space does not yet exist costs a token. Every other delegation, and a
//! host delegation for an existing space, is untouched and costs nothing. The
//! bucket is node-wide on purpose: a wave is many fresh DIDs, so a per-DID
//! bucket never trips, and the node may not see the real client address behind
//! its gateway.
//!
//! Off by default (`space_create_limit.enabled = false`): the request path then
//! adds one boolean test and nothing else. A refusal is reported by
//! one aggregated `info` line a minute (not warn: it needs no shipped event_code, so no dev-sam change): a count only, never a space, DID or key.

use std::{
    sync::Mutex,
    time::{Duration, Instant},
};
use tinycloud_auth::resource::SpaceId;
use tinycloud_core::{
    models::space,
    sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter},
    types::{Resource, SpaceIdWrap},
    util::Capability,
};

pub const DEFAULT_PER_MINUTE: u32 = 30;
pub const DEFAULT_BURST: u32 = 15;
const REPORT_WINDOW: Duration = Duration::from_secs(60);
const LOG_TARGET: &str = "tinycloud::space_create_limit";

#[derive(Debug)]
struct State {
    tokens: f64,
    refilled: Instant,
    refused_since_report: u64,
    reported: Instant,
}

/// Request guard for the managed limiter that never fails and never aborts launch.
///
/// A `&State<SpaceCreateLimiter>` parameter would make every Rocket instance that
/// mounts `/delegate` (every test harness included) refuse to launch unless it
/// managed the limiter. This guard reads the state off the Rocket instance
/// instead: no managed limiter means no limit.
pub struct MaybeLimiter<'r>(pub Option<&'r SpaceCreateLimiter>);

#[rocket::async_trait]
impl<'r> rocket::request::FromRequest<'r> for MaybeLimiter<'r> {
    type Error = std::convert::Infallible;

    async fn from_request(
        request: &'r rocket::Request<'_>,
    ) -> rocket::request::Outcome<Self, Self::Error> {
        rocket::request::Outcome::Success(Self(request.rocket().state::<SpaceCreateLimiter>()))
    }
}

#[derive(Debug)]
pub struct SpaceCreateLimiter {
    enabled: bool,
    burst: f64,
    per_second: f64,
    state: Mutex<State>,
}

impl SpaceCreateLimiter {
    pub fn new(config: &crate::config::SpaceCreateLimitConfig) -> Self {
        Self::at(config, Instant::now())
    }

    fn at(config: &crate::config::SpaceCreateLimitConfig, now: Instant) -> Self {
        let burst = f64::from(config.burst);
        Self {
            enabled: config.enabled,
            burst,
            per_second: f64::from(config.per_minute) / 60.0,
            state: Mutex::new(State {
                tokens: burst,
                refilled: now,
                refused_since_report: 0,
                reported: now,
            }),
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Take `count` tokens (at most one burst, so one large delegation is not
    /// refused forever). `false`: the bucket is short.
    fn take(&self, count: usize, now: Instant) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let elapsed = now.saturating_duration_since(state.refilled).as_secs_f64();
        state.tokens = (state.tokens + elapsed * self.per_second).min(self.burst);
        state.refilled = now;
        let need = (count as f64).min(self.burst);
        if state.tokens >= need {
            state.tokens -= need;
            return true;
        }
        state.refused_since_report += 1;
        if now.saturating_duration_since(state.reported) >= REPORT_WINDOW {
            let refused = std::mem::take(&mut state.refused_since_report);
            state.reported = now;
            tracing::info!(
                target: LOG_TARGET,
                refused,
                window_secs = REPORT_WINDOW.as_secs(),
                "new-space creation was refused by the node-wide rate limit"
            );
        }
        false
    }

    /// `Ok` when the delegation may proceed. A failed existence read lets it
    /// through: the delegate transaction answers its own database errors.
    pub async fn admit<C: ConnectionTrait>(
        &self,
        conn: &C,
        capabilities: &[Capability],
    ) -> Result<(), ()> {
        if !self.enabled {
            return Ok(());
        }
        let hosted = hosted_spaces(capabilities);
        if hosted.is_empty() {
            return Ok(());
        }
        let existing = match space::Entity::find()
            .filter(space::Column::Id.is_in(hosted.iter().cloned().map(SpaceIdWrap)))
            .all(conn)
            .await
        {
            Ok(rows) => rows.len(),
            Err(_) => return Ok(()),
        };
        let new_spaces = hosted.len().saturating_sub(existing);
        if new_spaces == 0 || self.take(new_spaces, Instant::now()) {
            Ok(())
        } else {
            Err(())
        }
    }
}

/// The distinct spaces a delegation asks to host, in the exact shape the
/// delegate transaction treats as space creation (`tinycloud.space/host` on a
/// bare space resource).
fn hosted_spaces(capabilities: &[Capability]) -> Vec<SpaceId> {
    let mut spaces: Vec<SpaceId> = Vec::new();
    for capability in capabilities {
        if let (Resource::TinyCloud(r), "tinycloud.space/host") =
            (&capability.resource, capability.ability.as_ref().as_ref())
        {
            if r.path().is_none()
                && r.service().as_str() == "space"
                && r.query().is_none()
                && r.fragment().is_none()
                && !spaces.contains(r.space())
            {
                spaces.push(r.space().clone());
            }
        }
    }
    spaces
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SpaceCreateLimitConfig;

    fn limiter(per_minute: u32, burst: u32) -> (SpaceCreateLimiter, Instant) {
        let now = Instant::now();
        (
            SpaceCreateLimiter::at(
                &SpaceCreateLimitConfig {
                    enabled: true,
                    per_minute,
                    burst,
                },
                now,
            ),
            now,
        )
    }

    #[test]
    fn a_burst_passes_then_the_bucket_refuses() {
        let (limiter, now) = limiter(60, 3);
        assert!(limiter.take(1, now));
        assert!(limiter.take(1, now));
        assert!(limiter.take(1, now));
        assert!(!limiter.take(1, now));
    }

    #[test]
    fn the_bucket_refills_at_the_configured_rate_and_never_past_the_burst() {
        let (limiter, now) = limiter(60, 2);
        assert!(limiter.take(2, now));
        assert!(!limiter.take(1, now));
        // 60 a minute = one token a second.
        assert!(limiter.take(1, now + Duration::from_secs(1)));
        assert!(!limiter.take(1, now + Duration::from_secs(1)));
        // A long idle period only refills to the burst.
        let later = now + Duration::from_secs(3600);
        assert!(limiter.take(2, later));
        assert!(!limiter.take(1, later));
    }

    #[test]
    fn a_delegation_hosting_more_spaces_than_the_burst_is_not_refused_forever() {
        let (limiter, now) = limiter(60, 2);
        assert!(limiter.take(5, now));
        assert!(!limiter.take(1, now));
    }

    fn capability(space: &SpaceId, service: &str, ability: &str, path: Option<&str>) -> Capability {
        Capability {
            resource: Resource::TinyCloud(space.clone().to_resource(
                service.parse().unwrap(),
                path.map(|p| p.parse().unwrap()),
                None,
                None,
            )),
            ability: ability.to_string().try_into().unwrap(),
            caveats: Default::default(),
        }
    }

    fn space_id(name: &str) -> SpaceId {
        format!("tinycloud:pkh:eip155:1:0x7bf3a8a21e8d5b4a5c6d7e8f9a0b1c2d3e4f5a6b:{name}")
            .parse()
            .unwrap()
    }

    #[test]
    fn only_a_bare_space_host_capability_counts_and_each_space_once() {
        let a = space_id("default");
        let b = space_id("other");
        let caps = vec![
            capability(&a, "space", "tinycloud.space/host", None),
            capability(&a, "space", "tinycloud.space/host", None),
            capability(&b, "space", "tinycloud.space/host", None),
            capability(&a, "kv", "tinycloud.kv/put", Some("notes")),
            capability(&a, "space", "tinycloud.space/host", Some("sub")),
        ];
        assert_eq!(hosted_spaces(&caps), vec![a, b]);
        assert!(
            hosted_spaces(&[capability(&space_id("x"), "kv", "tinycloud.kv/get", None)]).is_empty()
        );
    }

    #[test]
    fn the_limit_is_off_by_default_and_an_enabled_zero_rate_is_refused_at_startup() {
        let default = SpaceCreateLimitConfig::default();
        assert!(!default.enabled);
        assert!(!SpaceCreateLimiter::new(&default).enabled());
        assert!(default.validate().is_ok());
        let zero = SpaceCreateLimitConfig {
            enabled: true,
            per_minute: 0,
            burst: 5,
        };
        assert!(zero.validate().is_err());
        assert!(SpaceCreateLimitConfig {
            enabled: false,
            ..zero
        }
        .validate()
        .is_ok());
    }
}
