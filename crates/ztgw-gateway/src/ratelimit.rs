//! Per-client request rate limiting.
//!
//! A token bucket per client address, sharded so that concurrent requests from
//! different clients rarely contend on the same lock. A bucket refills
//! continuously at `requests / period_secs` tokens and holds at most
//! `requests`, so a client may burst to its allowance and then settles to the
//! sustained rate.
//!
//! The check runs *before* routing. A flood is therefore refused without
//! touching the router, the audit log, or an upstream — the point of a rate
//! limit is to make unwanted traffic cheap to turn away.

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ztgw_config::RateLimitConfig;

/// Independent lock shards.
///
/// Comfortably more than the number of cores a gateway is likely to run on, so
/// contention is negligible; many more would only waste memory.
const SHARDS: usize = 16;

/// Requests a shard handles before it is swept of idle clients.
///
/// Sweeping is a pass over the whole map, so it is amortised across many
/// requests rather than run per request. Without it a client rotating source
/// addresses would grow the map without bound.
const SWEEP_THRESHOLD: usize = 512;

/// One client's bucket.
#[derive(Debug)]
struct Bucket {
    /// Tokens available, at most the burst size.
    tokens: f64,
    /// When the bucket was last refilled.
    last: Instant,
}

/// A shard: the client map behind its own lock.
type Clients = Mutex<HashMap<IpAddr, Bucket>>;

/// Rate limits requests per client address.
#[derive(Debug)]
pub struct RateLimiter {
    /// Burst size, and the number of tokens granted per `period`.
    capacity: f64,
    /// Tokens granted per second.
    refill_per_sec: f64,
    /// How long a full bucket must sit idle before it is swept.
    period: Duration,
    shards: Vec<Clients>,
}

impl RateLimiter {
    /// Build a limiter from validated configuration.
    pub fn new(config: &RateLimitConfig) -> Self {
        // `validate` already rejects zero, but a limiter that divided by zero
        // or granted nothing would be a poor way to find out.
        let capacity = config.requests.max(1) as f64;
        let period = Duration::from_secs(config.period_secs.max(1));

        Self {
            capacity,
            refill_per_sec: capacity / period.as_secs_f64(),
            period,
            shards: (0..SHARDS).map(|_| Mutex::new(HashMap::new())).collect(),
        }
    }

    /// Whether `ip` may send one more request right now.
    pub fn allow(&self, ip: IpAddr) -> bool {
        self.allow_at(ip, Instant::now())
    }

    /// [`RateLimiter::allow`] against an explicit clock, so tests are
    /// deterministic.
    pub fn allow_at(&self, ip: IpAddr, now: Instant) -> bool {
        let Some(shard) = self.shard_for(&ip) else {
            // Unreachable while `SHARDS` is non-zero.
            return true;
        };
        let Ok(mut clients) = shard.lock() else {
            // A poisoned map means some other thread panicked while holding
            // this lock. Fail open: refusing all traffic because of an
            // unrelated bug is worse than dropping the limit briefly.
            return true;
        };

        if clients.len() >= SWEEP_THRESHOLD {
            self.sweep(&mut clients, now);
        }

        let bucket = clients.entry(ip).or_insert(Bucket {
            tokens: self.capacity,
            last: now,
        });

        // Refill for the time elapsed, capped at the burst size so an idle
        // client cannot bank credit for a later flood.
        let elapsed = now.saturating_duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        bucket.last = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Drop buckets that have been idle for a whole period.
    ///
    /// A bucket untouched for `period` has refilled to capacity — the refill
    /// rate is exactly `capacity / period` — so it is indistinguishable from
    /// one just created and can go without changing any decision.
    fn sweep(&self, clients: &mut HashMap<IpAddr, Bucket>, now: Instant) {
        clients.retain(|_, bucket| now.saturating_duration_since(bucket.last) < self.period);
    }

    /// The index of the shard responsible for `ip`.
    fn shard_index(ip: &IpAddr) -> usize {
        let mut hasher = DefaultHasher::new();
        ip.hash(&mut hasher);
        // `SHARDS` is a small non-zero constant, so the modulus cannot overflow.
        usize::try_from(hasher.finish() % SHARDS as u64).unwrap_or(0)
    }

    /// The shard responsible for `ip`.
    fn shard_for(&self, ip: &IpAddr) -> Option<&Clients> {
        self.shards.get(Self::shard_index(ip))
    }

    /// Clients currently tracked, across all shards. For tests only.
    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.shards
            .iter()
            .filter_map(|shard| shard.lock().ok())
            .map(|clients| clients.len())
            .sum()
    }
}
#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn config(requests: u64, period_secs: u64) -> RateLimitConfig {
        RateLimitConfig {
            requests,
            period_secs,
        }
    }

    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));

    #[test]
    fn a_client_may_burst_to_its_allowance_and_no_further() {
        let limiter = RateLimiter::new(&config(3, 60));
        let now = Instant::now();

        assert!(limiter.allow_at(IP, now), "first request");
        assert!(limiter.allow_at(IP, now), "second request");
        assert!(limiter.allow_at(IP, now), "third request");
        assert!(!limiter.allow_at(IP, now), "fourth request is over budget");
    }

    #[test]
    fn a_second_client_is_unaffected_by_the_first() {
        let limiter = RateLimiter::new(&config(1, 60));
        let now = Instant::now();
        let other = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));

        assert!(limiter.allow_at(IP, now));
        assert!(!limiter.allow_at(IP, now));
        assert!(limiter.allow_at(other, now), "buckets are per client");
    }

    #[test]
    fn the_bucket_refills_over_time() {
        // One token per second: spend the burst, wait, spend again.
        let limiter = RateLimiter::new(&config(2, 2));
        let now = Instant::now();

        assert!(limiter.allow_at(IP, now));
        assert!(limiter.allow_at(IP, now));
        assert!(!limiter.allow_at(IP, now));

        // One second later exactly one token has come back.
        let later = now + Duration::from_secs(1);
        assert!(limiter.allow_at(IP, later));
        assert!(!limiter.allow_at(IP, later));
    }

    #[test]
    fn an_idle_client_cannot_bank_credit_for_a_flood() {
        let limiter = RateLimiter::new(&config(5, 60));
        let now = Instant::now();
        assert!(limiter.allow_at(IP, now));

        // A year of idling must not produce a year of burst.
        let much_later = now + Duration::from_secs(60 * 60 * 24 * 365);
        let mut served = 0;
        for _ in 0..100 {
            if limiter.allow_at(IP, much_later) {
                served += 1;
            }
        }
        assert_eq!(served, 5, "burst is capped at the configured allowance");
    }

    #[test]
    fn a_sweep_drops_buckets_that_have_gone_idle() {
        let limiter = RateLimiter::new(&config(10, 60));
        let now = Instant::now();
        assert!(limiter.allow_at(IP, now));

        let shard = limiter.shard_for(&IP).expect("shard exists");
        let mut clients = shard.lock().expect("unpoisoned");

        // Within the period the bucket is still live, so a sweep keeps it.
        limiter.sweep(&mut clients, now + Duration::from_secs(30));
        assert_eq!(clients.len(), 1, "a recent bucket survives the sweep");

        // Past the period the bucket has refilled to capacity and is
        // indistinguishable from one just created, so the sweep may drop it.
        limiter.sweep(&mut clients, now + Duration::from_secs(61));
        assert!(clients.is_empty(), "an idle bucket is swept");
    }

    #[test]
    fn idle_buckets_are_swept_so_memory_stays_bounded() {
        let limiter = RateLimiter::new(&config(10, 60));
        let now = Instant::now();

        // Gather enough addresses that land in one shard to trip its sweep
        // threshold. Which addresses those are does not matter.
        let target = RateLimiter::shard_index(&IP);
        let mut crowded = Vec::new();
        for i in 0..65_536u32 {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 0, (i >> 8) as u8, i as u8));
            if RateLimiter::shard_index(&ip) == target {
                crowded.push(ip);
                if crowded.len() > SWEEP_THRESHOLD {
                    break;
                }
            }
        }
        assert!(
            crowded.len() > SWEEP_THRESHOLD,
            "the address space should supply enough clients for one shard"
        );

        // The request that carried the shard past its threshold swept it, but
        // every bucket was brand new, so nothing was dropped.
        for ip in &crowded {
            assert!(limiter.allow_at(*ip, now));
        }
        assert_eq!(limiter.tracked(), crowded.len());

        // A period later that shard is swept again, and this time every bucket
        // has gone idle. The client that triggered the sweep is the only one
        // left, recreated with a full allowance.
        let later = now + Duration::from_secs(61);
        let last = *crowded.last().expect("non-empty");
        assert!(limiter.allow_at(last, later));
        assert_eq!(limiter.tracked(), 1, "the idle buckets were swept");
    }

    #[test]
    fn a_zero_allowance_still_lets_one_request_through() {
        // Configuration is validated, but a limiter that refused everything
        // would take the gateway down rather than degrade it.
        let limiter = RateLimiter::new(&config(0, 60));
        let now = Instant::now();
        assert!(limiter.allow_at(IP, now));
        assert!(!limiter.allow_at(IP, now));
    }

    #[test]
    fn addresses_spread_across_the_shards() {
        // Not every shard need be hit by any one address, but a run of
        // addresses should land in more than one place.
        let mut shards = std::collections::HashSet::new();
        for i in 0..64u16 {
            let ip = IpAddr::V4(Ipv4Addr::new(192, 168, (i >> 8) as u8, i as u8));
            shards.insert(RateLimiter::shard_index(&ip));
        }
        assert!(shards.len() > 1, "hashing should spread addresses");
        assert!(
            shards.iter().all(|&s| s < SHARDS),
            "every index must be in range"
        );
    }

    #[test]
    fn an_ipv6_client_is_limited_exactly_like_an_ipv4_one() {
        // The key is an `IpAddr`, so nothing in the bucket distinguishes v6
        // from v4. That is the point: a gateway on an IPv6-only network would
        // otherwise be unthrottled, and rate limiting would be a feature that
        // works for half the internet.
        let limiter = RateLimiter::new(&config(2, 60));
        let now = Instant::now();
        let v6: IpAddr = "2001:db8::1".parse().expect("a valid v6 address");

        assert!(limiter.allow_at(v6, now));
        assert!(limiter.allow_at(v6, now));
        assert!(!limiter.allow_at(v6, now), "a v6 client is limited too");

        // A different v6 address gets its own bucket.
        let other: IpAddr = "2001:db8::2".parse().expect("a valid v6 address");
        assert!(limiter.allow_at(other, now));

        // And an IPv4 client is untouched by either flood.
        assert!(limiter.allow_at(IP, now));
    }

    #[test]
    fn ipv6_clients_spread_across_the_shards() {
        // `shard_index` hashes the whole `IpAddr`. If v6 addresses all landed
        // in one shard they would serialise behind a single lock, and that one
        // shard would sweep far more often than the rest.
        let mut shards = std::collections::HashSet::new();
        for i in 0..64u16 {
            let ip: IpAddr = format!("2001:db8::{i}")
                .parse()
                .expect("a valid v6 address");
            shards.insert(RateLimiter::shard_index(&ip));
        }
        assert!(shards.len() > 1, "v6 addresses should spread too");
        assert!(
            shards.iter().all(|&s| s < SHARDS),
            "every index must be in range"
        );
    }
}
