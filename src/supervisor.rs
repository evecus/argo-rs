//! HA 连接监督：每条连接一个独立任务，各自带 connIndex、各自断线退避重连。
//!
//! 对照官方 cloudflared supervisor：
//!   - 连接分散到不同 region / 不同 IP（见 `EdgePool`）
//!   - 启动时错峰（官方 registrationInterval = 1s）
//!   - auto 协议：QUIC 连续失败按连接单独回退到 HTTP/2，冷却期过后重试 QUIC
//!     （官方无全局永久降级；偶发丢包不应让全部连接永久卡在 TCP 队头阻塞）
//!   - 连续失败达到阈值后重新发现 edge 地址（官方启动时只发现一次，长驻进程
//!     遇到 SNI 干扰 / edge IP 段被临时阻断时，重连始终撞同一批 IP；重新发现
//!     等价于"自动换一批 edge IP"，无需人工重启）

use crate::config::ConfigStore;
use crate::discovery::EdgePool;
use crate::metrics::RegisteredConns;
use crate::token::TunnelToken;
use crate::{h2, quic};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::watch;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Protocol {
    Auto,
    Quic,
    Http2,
}

/// 首条（0 号）连接的启动结果：官方先等它注册成功，再起其余 HA 连接。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Startup {
    Pending,
    /// 0 号连接已注册；`quic` 为其实际使用的传输。
    Ready { quic: bool },
    /// 不可恢复错误（edge 拒绝且 should_retry=false），应整体退出。
    Fatal(String),
}

pub struct Shared {
    pub startup: watch::Sender<Startup>,
    pub pool: EdgePool,
    pub token: TunnelToken,
    pub secret: Vec<u8>,
    pub config: Arc<ConfigStore>,
    pub protocol: Protocol,
    /// 已注册的隧道连接数（metrics /ready 用）。
    pub registered_conns: RegisteredConns,
    /// 优雅退出宽限期（官方 --grace-period，默认 30s）。
    pub grace: Duration,
    /// --region 参数（edge 重新发现时使用）。
    pub region: Option<String>,
    /// --edge 覆盖地址；非空时重新发现走 resolve_override 而非 SRV 查询。
    pub edge_override: Option<String>,
    /// 上次 edge 重新发现的时间（节流：多条连接不会重复触发）。
    pub last_rediscover: Mutex<Option<Instant>>,
}

/// QUIC 连续失败 N 次后，本连接临时回退 HTTP/2。
const QUIC_FAILS_BEFORE_FALLBACK: u32 = 2;
/// 回退冷却期：到期后重试 QUIC，不再永久降级。
const QUIC_FALLBACK_COOLDOWN: Duration = Duration::from_secs(300);
/// 其余 HA 连接的启动间隔（官方 registrationInterval）。
pub const STAGGER: Duration = Duration::from_secs(1);
const MAX_BACKOFF_SECS: u64 = 30;
/// 单条连接连续失败达到该次数后，重新发现 edge 地址（自动换一批 edge IP）。
const REDISCOVER_AFTER_FAILURES: u32 = 5;
/// 两次 edge 重新发现的最小间隔（节流，避免多条连接重复触发 / 频繁查询 DNS）。
const REDISCOVER_MIN_INTERVAL: Duration = Duration::from_secs(60);

/// auto 模式下，QUIC 在注册前连续失败达到阈值才临时回退 H2。
fn should_fallback(use_quic: bool, protocol: Protocol, failures: u32) -> bool {
    use_quic && protocol == Protocol::Auto && failures >= QUIC_FAILS_BEFORE_FALLBACK
}

/// 连续失败达到阈值时重新发现 edge 地址：启动时只发现一次的长驻进程，
/// 遇到 edge IP 段被临时阻断（如 SNI 干扰导致的 TLS 握手 EOF）时，
/// 重连永远撞同一批 IP；重新发现等价于"自动换一批 IP"，无需人工重启。
/// 节流窗口内多条连接的触发会合并为一次实际查询。
async fn maybe_rediscover_edges(shared: &Shared, failures: u32) {
    if failures == 0 || !failures.is_multiple_of(REDISCOVER_AFTER_FAILURES) {
        return;
    }
    {
        let mut slot = shared.last_rediscover.lock().unwrap();
        if let Some(t) = *slot {
            if t.elapsed() < REDISCOVER_MIN_INTERVAL {
                return;
            }
        }
        // 先占位再查询：并发触发时后到者会因时间戳更新而直接返回。
        *slot = Some(Instant::now());
    }
    let result = if let Some(edge) = &shared.edge_override {
        crate::discovery::resolve_override(edge).await.map(|addrs| vec![addrs])
    } else {
        crate::discovery::discover_edges(shared.region.as_deref()).await
    };
    match result {
        Ok(regions) => {
            let count: usize = regions.iter().map(|r| r.len()).sum();
            if shared.pool.replace(regions) {
                info!(count, "连续失败后已重新发现 edge 地址，后续重连使用新地址池");
            } else {
                warn!("edge 重新发现结果无效，保留旧地址池");
            }
        }
        Err(e) => warn!(error = format!("{:#}", e), "edge 重新发现失败，保留旧地址池"),
    }
}

/// 必须在 LocalSet 内运行（capnp-rpc 依赖 spawn_local）。仅在 `shutdown` 后返回。
///
/// `initial_h2`：0 号连接已确认只能走 H2 时，其余连接直接从 H2 起步（官方沿用首条的协议），
/// 冷却期后同样会重试 QUIC。
pub async fn run_connection(idx: usize, shared: Arc<Shared>, shutdown: CancellationToken, initial_h2: bool) {
    let mut failures: u32 = 0;
    let mut attempt: usize = 0;
    // 本连接的 QUIC→H2 临时回退：冷却期后重试 QUIC（按连接单独回退，对齐官方）。
    let mut prefer_h2_until: Option<Instant> =
        (initial_h2 && shared.protocol == Protocol::Auto).then(|| Instant::now() + QUIC_FALLBACK_COOLDOWN);

    while !shutdown.is_cancelled() {
        let edge = shared.pool.pick(idx, attempt);
        attempt += 1;

        // 冷却期已过：重置回退状态，重新尝试 QUIC。
        if let Some(t) = prefer_h2_until {
            if Instant::now() >= t {
                prefer_h2_until = None;
                failures = 0;
                info!("QUIC 回退冷却期结束，重试 QUIC");
            }
        }

        let use_quic = match shared.protocol {
            Protocol::Quic => true,
            Protocol::Http2 => false,
            Protocol::Auto => prefer_h2_until.is_none(),
        };

        let registered = Arc::new(AtomicBool::new(false));
        let registered_conns = shared.registered_conns.clone();
        let registered_flag = registered.clone();
        let startup_shared = shared.clone();
        let on_registered = move || {
            registered_flag.store(true, Ordering::Relaxed);
            if idx == 0 {
                startup_shared.startup.send_if_modified(|s| {
                    if *s == Startup::Pending {
                        *s = Startup::Ready { quic: use_quic };
                        true
                    } else {
                        false
                    }
                });
            }
            registered_conns.fetch_add(1, Ordering::Relaxed);
        };

        let result = if use_quic {
            quic::run(edge, idx as u8, &shared.token, &shared.secret, shared.config.clone(), shutdown.clone(), shared.grace, &on_registered).await
        } else {
            h2::run(edge, idx as u8, &shared.token, &shared.secret, shared.config.clone(), shutdown.clone(), shared.grace, &on_registered).await
        };
        shared.pool.release(idx);

        let was_registered = registered.load(Ordering::Relaxed);
        if was_registered {
            shared.registered_conns.fetch_sub(1, Ordering::Relaxed);
        }
        match result {
            Ok(()) => break, // 只有收到退出信号才会 Ok
            Err(e) => {
                // 启动阶段 0 号连接被 edge 明确拒绝且不可重试：不再重连，通知 main 退出。
                if idx == 0 && e.downcast_ref::<crate::rpc::FatalRegistration>().is_some() {
                    let msg = format!("{:#}", e);
                    let was_pending = shared.startup.send_if_modified(|s| {
                        if *s == Startup::Pending {
                            *s = Startup::Fatal(msg.clone());
                            true
                        } else {
                            false
                        }
                    });
                    if was_pending {
                        break;
                    }
                }
                warn!(error = format!("{:#}", e), %edge, "连接中断，准备重连")
            }
        }
        if shutdown.is_cancelled() {
            break;
        }

        if was_registered {
            failures = 0;
        } else {
            failures += 1;
            maybe_rediscover_edges(&shared, failures).await;
            if should_fallback(use_quic, shared.protocol, failures) {
                prefer_h2_until = Some(Instant::now() + QUIC_FALLBACK_COOLDOWN);
                warn!(
                    cooldown_secs = QUIC_FALLBACK_COOLDOWN.as_secs(),
                    "QUIC 连续失败，本连接临时回退到 HTTP/2 (TCP 7844)，冷却期后重试 QUIC"
                );
            }
        }

        // 指数退避 1s,2s,4s…最多 30s，外加 <1s 抖动避免 4 条连接同时重连。
        // 握手 EOF 这类快速失败没必要退到分钟级：封顶 30s 加快对路径恢复的感知。
        let secs = (1u64 << failures.min(6)).min(MAX_BACKOFF_SECS);
        let jitter = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_millis() as u64)
            .unwrap_or(0);
        let delay = Duration::from_millis(secs * 1000 + jitter);
        info!(?delay, "等待后重连");
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = shutdown.cancelled() => break,
        }
    }
    info!("连接任务已退出");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_only_in_auto_after_threshold() {
        assert!(!should_fallback(true, Protocol::Auto, 1));
        assert!(should_fallback(true, Protocol::Auto, 2));
        // 强制 quic / http2、或本次本来就是 H2：不触发回退。
        assert!(!should_fallback(true, Protocol::Quic, 10));
        assert!(!should_fallback(false, Protocol::Auto, 10));
        assert!(!should_fallback(false, Protocol::Http2, 10));
    }
}
