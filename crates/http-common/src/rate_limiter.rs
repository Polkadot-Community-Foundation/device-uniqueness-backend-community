use axum::extract::Request;
use axum::http::HeaderMap;
pub use config::Config;
use governor::{
    clock::{self, Clock, QuantaClock},
    NotUntil, Quota,
};
use state_store::MokaStateStore;
use std::{
    net::IpAddr,
    num::NonZeroU32,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
    time::Duration,
};
mod config;
mod state_store;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Paid {
    Quota,
    Credit,
}

#[derive(Clone)]
pub struct RateLimiter {
    limiter: Arc<governor::RateLimiter<String, MokaStateStore, clock::QuantaClock>>,
    credits: moka::sync::Cache<String, Arc<AtomicU32>>,
    max_burst: u32,
    trusted_proxy_hops: u8,
}

impl RateLimiter {
    pub fn new(config: Config) -> Result<Self, anyhow::Error> {
        let Ok(_) = tokio::runtime::Handle::try_current() else {
            anyhow::bail!("Failed to construct the rate-limiter, no Tokio runtime detected")
        };
        if config.max_burst == 0 {
            anyhow::bail!("Failed to construct the rate-limiter, max-burst must be non-zero")
        };
        Ok({
            let quota = {
                let replenish_interval_ns =
                    Duration::from_secs(config.window_secs).as_nanos() / (config.max_burst as u128);
                Quota::with_period(Duration::from_nanos(replenish_interval_ns as u64))
                    .expect("rate limiter expects a valid period")
                    .allow_burst(
                        NonZeroU32::new(config.max_burst)
                            .expect("can't use 0 as rate limiter's max_burst_size"),
                    )
            };
            let state = MokaStateStore::new(config.entry_limit, config.tti_secs);
            let clock = QuantaClock::default();
            let state = governor::RateLimiter::new(quota, state, clock);
            let credits = moka::sync::Cache::builder()
                .max_capacity(config.entry_limit)
                .time_to_idle(Duration::from_secs(config.tti_secs))
                .build();
            Self {
                limiter: Arc::new(state),
                credits,
                max_burst: config.max_burst,
                trusted_proxy_hops: config.trusted_proxy_hops,
            }
        })
    }
}
/// A refused request: the whole seconds until its key may pass again, which
/// is the `Retry-After` value every service answers a `429` with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused {
    pub retry_after_secs: u64,
}

impl RateLimiter {
    /// Checks the limit for a given key. Refused, it says how long until the
    /// key may pass again.
    pub async fn allow(&self, key: String) -> Result<Paid, Refused> {
        if self.spend_credit(&key) {
            return Ok(Paid::Credit);
        }
        self.limiter.check_key(&key).map(|()| Paid::Quota).map_err(
            |not_until: NotUntil<clock::QuantaInstant>| Refused {
                retry_after_secs: not_until.wait_time_from(self.current_time()).as_secs(),
            },
        )
    }

    pub fn refund(&self, key: String, paid: Paid) {
        if paid != Paid::Quota {
            return;
        }
        let banked = self.credits.get_with(key, || Arc::new(AtomicU32::new(0)));
        let _ = banked.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
            (held < self.max_burst).then_some(held + 1)
        });
    }

    /// Spend one banked credit for `key`, if it has any.
    fn spend_credit(&self, key: &str) -> bool {
        let Some(banked) = self.credits.get(key) else {
            return false;
        };
        banked
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                held.checked_sub(1)
            })
            .is_ok()
    }

    /// returns current time offset on the clock
    pub fn current_time(&self) -> clock::QuantaInstant {
        self.limiter.clock().now()
    }

    /// extracts IP from request
    pub fn client_ip(&self, req: &Request) -> String {
        let headers = req.headers();
        if self.trusted_proxy_hops > 0 {
            // Behind configured proxies only their `X-Forwarded-For` entries are
            // trusted; the single-value headers below are client-settable there.
            return forwarded_client(headers, self.trusted_proxy_hops)
                .map_or_else(|| "unknown".to_owned(), |addr| addr.to_string());
        }

        if let Ok(addr) = client_ip::rightmost_x_forwarded_for(headers) {
            return addr.to_string();
        };

        if let Ok(addr) = client_ip::cf_connecting_ip(headers) {
            return addr.to_string();
        };

        if let Ok(addr) = client_ip::true_client_ip(headers) {
            return addr.to_string();
        };

        "unknown".to_owned()
    }
}

/// The `X-Forwarded-For` entry `hops` places left of the rightmost one, across
/// every header line in order. Only that suffix is read, from the right, so the
/// entries further left, which may be client-supplied, are neither chosen nor
/// decoded. A chain too short to hold the client address, or a value at that
/// position that is not an IP address, yields `None`.
fn forwarded_client(headers: &HeaderMap, hops: u8) -> Option<IpAddr> {
    let entry = headers
        .get_all("x-forwarded-for")
        .iter()
        .rev()
        .flat_map(|value| value.as_bytes().rsplit(|byte| *byte == b','))
        .nth(usize::from(hops))?;
    std::str::from_utf8(entry).ok()?.trim().parse().ok()
}

#[cfg(test)]
mod test {
    use crate::{
        rate_limiter::{Config, Paid},
        RateLimiter,
    };

    #[tokio::test]
    async fn a_refund_returns_exactly_one_request_to_the_key() {
        let limit =
            RateLimiter::new(Config::default().set_window_secs(10).set_max_burst(1)).unwrap();

        let paid = limit.allow("test".to_owned()).await.unwrap();
        assert_eq!(paid, Paid::Quota);
        assert!(limit.allow("test".to_owned()).await.is_err());

        limit.refund("test".to_owned(), paid);
        assert_eq!(limit.allow("test".to_owned()).await.unwrap(), Paid::Credit);
        // One refund, one request: the credit is not reusable.
        assert!(limit.allow("test".to_owned()).await.is_err());
        // And it is the refunded key alone that got it back.
        limit.refund("test".to_owned(), Paid::Quota);
        let _ = limit.allow("other".to_owned()).await.unwrap();
        assert!(limit.allow("other".to_owned()).await.is_err());
    }

    #[tokio::test]
    async fn banked_credits_stop_at_the_burst_ceiling() {
        let limit =
            RateLimiter::new(Config::default().set_window_secs(600).set_max_burst(2)).unwrap();

        for _ in 0..10 {
            limit.refund("test".to_owned(), Paid::Quota);
        }
        for _ in 0..2 {
            let _ = limit.allow("test".to_owned()).await.unwrap();
        }
        // The two banked credits, then the quota's own two.
        for _ in 0..2 {
            let _ = limit.allow("test".to_owned()).await.unwrap();
        }
        assert!(limit.allow("test".to_owned()).await.is_err());
    }

    #[tokio::test]
    async fn a_credit_paid_request_cannot_refund_itself() {
        let limit =
            RateLimiter::new(Config::default().set_window_secs(600).set_max_burst(1)).unwrap();

        let paid = limit.allow("test".to_owned()).await.unwrap();
        assert_eq!(paid, Paid::Quota);
        limit.refund("test".to_owned(), paid);

        let paid = limit.allow("test".to_owned()).await.unwrap();
        assert_eq!(paid, Paid::Credit);
        limit.refund("test".to_owned(), paid);
        assert!(limit.allow("test".to_owned()).await.is_err());
    }

    #[tokio::test]
    async fn retry_after() {
        let limit =
            RateLimiter::new(Config::default().set_window_secs(10).set_max_burst(1)).unwrap();

        let _ = limit.allow("test".to_owned()).await.unwrap();
        let timeout = limit
            .allow("test".to_owned())
            .await
            .unwrap_err()
            .retry_after_secs;
        assert!(timeout > 0);
    }

    fn request(forwarded_for: &[&str], other: &[(&str, &str)]) -> axum::extract::Request {
        let mut builder = axum::http::Request::builder().uri("/");
        for value in forwarded_for {
            builder = builder.header("x-forwarded-for", *value);
        }
        for (name, value) in other {
            builder = builder.header(*name, *value);
        }
        builder.body(axum::body::Body::empty()).unwrap()
    }

    fn limiter(hops: u8) -> RateLimiter {
        RateLimiter::new(Config::default().set_trusted_proxy_hops(hops)).unwrap()
    }

    #[tokio::test]
    async fn without_trusted_hops_the_rightmost_entry_is_the_client() {
        let limit = limiter(0);
        let req = request(&["203.0.113.7, 198.51.100.1"], &[]);
        assert_eq!(limit.client_ip(&req), "198.51.100.1");
        let req = request(&[], &[("cf-connecting-ip", "192.0.2.9")]);
        assert_eq!(limit.client_ip(&req), "192.0.2.9");
        assert_eq!(limit.client_ip(&request(&[], &[])), "unknown");
    }

    #[tokio::test]
    async fn one_hop_skips_the_load_balancer_address() {
        let req = request(&["203.0.113.7,198.51.100.1"], &[]);
        assert_eq!(limiter(1).client_ip(&req), "203.0.113.7");
        let req = request(&["  203.0.113.7 , 198.51.100.1 "], &[]);
        assert_eq!(limiter(1).client_ip(&req), "203.0.113.7");
    }

    #[tokio::test]
    async fn two_hops_skip_both_proxy_addresses() {
        let req = request(&["203.0.113.7, 198.51.100.1, 10.0.0.5"], &[]);
        assert_eq!(limiter(2).client_ip(&req), "203.0.113.7");
    }

    #[tokio::test]
    async fn a_client_supplied_prefix_is_never_chosen() {
        let limit = limiter(1);
        let req = request(&["6.6.6.6, 7.7.7.7, 203.0.113.7, 198.51.100.1"], &[]);
        assert_eq!(limit.client_ip(&req), "203.0.113.7");
        // A prefix sent as its own header line counts the same way.
        let req = request(&["6.6.6.6, 7.7.7.7", "203.0.113.7, 198.51.100.1"], &[]);
        assert_eq!(limit.client_ip(&req), "203.0.113.7");
        // Rotating the prefix does not rotate the key.
        let req = request(&["8.8.8.8, 203.0.113.7, 198.51.100.1"], &[]);
        assert_eq!(limit.client_ip(&req), "203.0.113.7");
    }

    #[tokio::test]
    async fn ipv6_entries_are_parsed() {
        let req = request(&["2001:db8::7, 2600:1901::1"], &[]);
        assert_eq!(limiter(1).client_ip(&req), "2001:db8::7");
    }

    #[tokio::test]
    async fn with_trusted_hops_only_forwarded_for_is_read() {
        let limit = limiter(1);
        let spoofable = [
            ("cf-connecting-ip", "192.0.2.9"),
            ("true-client-ip", "192.0.2.10"),
        ];
        assert_eq!(limit.client_ip(&request(&[], &spoofable)), "unknown");
        assert_eq!(limit.client_ip(&request(&[], &[])), "unknown");
    }

    #[tokio::test]
    async fn a_chain_without_room_for_the_client_is_unknown() {
        assert_eq!(
            limiter(1).client_ip(&request(&["203.0.113.7"], &[])),
            "unknown"
        );
        let req = request(&["203.0.113.7, 198.51.100.1"], &[]);
        assert_eq!(limiter(2).client_ip(&req), "unknown");
    }

    #[tokio::test]
    async fn a_malformed_entry_in_the_client_position_is_unknown() {
        let limit = limiter(1);
        let req = request(&["6.6.6.6, not-an-ip, 198.51.100.1"], &[]);
        assert_eq!(limit.client_ip(&req), "unknown");
        let req = request(&["6.6.6.6, , 198.51.100.1"], &[]);
        assert_eq!(limit.client_ip(&req), "unknown");
    }

    fn request_with_raw(lines: &[&[u8]], other: &[(&str, &str)]) -> axum::extract::Request {
        let mut req = request(&[], other);
        for line in lines {
            req.headers_mut().append(
                "x-forwarded-for",
                axum::http::HeaderValue::from_bytes(line).unwrap(),
            );
        }
        req
    }

    #[tokio::test]
    async fn without_trusted_hops_only_the_last_line_counts() {
        let limit = limiter(0);
        let req = request(&["203.0.113.7", "198.51.100.1, 198.51.100.2"], &[]);
        assert_eq!(limit.client_ip(&req), "198.51.100.2");
        let req = request(
            &["198.51.100.1, not-an-ip"],
            &[("cf-connecting-ip", "192.0.2.9")],
        );
        assert_eq!(limit.client_ip(&req), "192.0.2.9");
        let req = request(&[], &[("true-client-ip", "192.0.2.10")]);
        assert_eq!(limit.client_ip(&req), "192.0.2.10");
        let req = request_with_raw(&[b"\xff"], &[("cf-connecting-ip", "192.0.2.9")]);
        assert_eq!(limit.client_ip(&req), "192.0.2.9");
    }

    #[tokio::test]
    async fn a_non_ascii_client_line_does_not_hide_the_trusted_entries() {
        let req = request_with_raw(&[b"\xff\xfe", b"203.0.113.7, 198.51.100.1"], &[]);
        assert_eq!(limiter(1).client_ip(&req), "203.0.113.7");
        let req = request_with_raw(&[b"\xff, 203.0.113.7, 198.51.100.1"], &[]);
        assert_eq!(limiter(1).client_ip(&req), "203.0.113.7");
    }

    #[tokio::test]
    async fn the_trusted_suffix_may_span_header_lines() {
        let req = request(&["6.6.6.6, 203.0.113.7", "198.51.100.1"], &[]);
        assert_eq!(limiter(1).client_ip(&req), "203.0.113.7");
        let req = request(&["6.6.6.6", "", "203.0.113.7, 198.51.100.1"], &[]);
        assert_eq!(limiter(1).client_ip(&req), "203.0.113.7");
    }

    #[tokio::test]
    async fn only_bare_addresses_are_accepted_in_the_client_position() {
        let limit = limiter(1);
        for entry in ["203.0.113.7:5678", "[2001:db8::7]", "fe80::1%eth0", ""] {
            let req = request(&[&format!("{entry}, 198.51.100.1")], &[]);
            assert_eq!(limit.client_ip(&req), "unknown", "{entry:?}");
        }
        let req = request(&["::ffff:203.0.113.7, 198.51.100.1"], &[]);
        assert_eq!(limit.client_ip(&req), "::ffff:203.0.113.7");
    }

    #[tokio::test]
    async fn the_largest_hop_count_is_honoured() {
        let suffix = ["10.0.0.1"; 8].join(", ");
        let req = request(&[&format!("6.6.6.6, 203.0.113.7, {suffix}")], &[]);
        assert_eq!(limiter(8).client_ip(&req), "203.0.113.7");
    }
}
