// capnp 生成代码用 crate::<模块名>:: 绝对路径自引用，必须以确切名字挂在 crate 根。
// 生成代码含大量本实现用不到的 RPC 结构，统一压制其 lint 噪音。
#[allow(dead_code, unused_imports, unused_parens, non_camel_case_types, clippy::all)]
mod tunnelrpc_capnp {
    include!(concat!(env!("OUT_DIR"), "/tunnelrpc_capnp.rs"));
}
#[allow(dead_code, unused_imports, unused_parens, non_camel_case_types, clippy::all)]
mod quic_metadata_protocol_capnp {
    include!(concat!(env!("OUT_DIR"), "/quic_metadata_protocol_capnp.rs"));
}

mod config;
mod discovery;
mod h2;
mod h2io;
mod metrics;
mod origin;
mod origin_h2;
mod proxy;
mod quic;
mod rpc;
mod stream;
mod supervisor;
mod token;
mod tls;
mod wsframe;

use anyhow::{Context, Result};
use clap::Parser;
use config::ConfigStore;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex, OnceLock};
use tokio::task::LocalSet;
use tokio_util::sync::CancellationToken;
use tracing::Instrument;
use token::TunnelToken;
use tracing::{info, warn};

#[derive(Parser, Debug)]
#[command(name = "argo-rs", version, about = "精简版 Cloudflare Tunnel 客户端")]
struct Args {
    /// 官方 Cloudflare Tunnel token（与 --token-file 二选一）
    #[arg(long)]
    token: Option<String>,
    /// 从文件读取 token
    #[arg(long)]
    token_file: Option<PathBuf>,
    /// 指定 edge region，例如 us
    #[arg(long)]
    region: Option<String>,
    /// 手动指定 edge 地址 host:port，跳过 SRV 发现
    #[arg(long)]
    edge: Option<String>,
    /// 边缘传输协议：auto（QUIC 优先，失败按连接回退 HTTP/2，冷却期后重试 QUIC，默认）、quic、http2
    #[arg(long, default_value = "auto", value_parser = ["auto", "quic", "http2"])]
    protocol: String,
    /// 到 edge 的并行隧道连接数（官方默认 4）
    #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u8).range(1..=8))]
    ha_connections: u8,
    /// metrics/健康检查端点监听地址（官方 --metrics 默认 localhost:20241）
    #[arg(long, default_value = "127.0.0.1:20241")]
    metrics: String,
    /// 优雅退出宽限期：注销后等在途请求跑完的时间（官方 --grace-period 默认 30s）
    #[arg(long, default_value = "30s")]
    grace_period: String,
    /// 日志级别（trace/debug/info/warn/error，官方 --loglevel 默认 info）
    #[arg(long, default_value = "info")]
    loglevel: String,
    /// 日志写入文件（官方 --logfile）
    #[arg(long)]
    logfile: Option<PathBuf>,
    /// 兼容官方参数：argo-rs 不做自动更新，此开关仅为参数兼容
    #[arg(long)]
    no_autoupdate: bool,
}

static LOG_FILE: OnceLock<Mutex<std::fs::File>> = OnceLock::new();

/// 日志文件写入器：持有全局静态文件的引用。
struct LogFileWriter(&'static Mutex<std::fs::File>);

struct LockedWriter(std::sync::MutexGuard<'static, std::fs::File>);

impl std::io::Write for LockedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogFileWriter {
    type Writer = LockedWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LockedWriter(self.0.lock().unwrap_or_else(|p| p.into_inner()))
    }
}

// 不再限制 worker 线程数：默认按可用 CPU 核数创建 tokio worker，
// 大流量场景下 HTTP/WebSocket 代理任务可以充分并行。
#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    // 日志：级别用 --loglevel（或 RUST_LOG），--logfile 重定向到文件。
    let filter = tracing_subscriber::EnvFilter::try_new(&args.loglevel)
        .or_else(|_| tracing_subscriber::EnvFilter::try_from_default_env())
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    match &args.logfile {
        Some(path) => {
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .with_context(|| format!("打开日志文件失败: {}", path.display()))?;
            let _ = LOG_FILE.set(Mutex::new(file));
            builder.with_writer(LogFileWriter(LOG_FILE.get().expect("log file"))).init();
        }
        None => builder.init(),
    }
    if args.no_autoupdate {
        info!("--no-autoupdate：argo-rs 本身不自动更新，参数仅作兼容");
    }

    let token_str = match (&args.token, &args.token_file) {
        (Some(t), _) => t.clone(),
        (None, Some(path)) => std::fs::read_to_string(path)
            .with_context(|| format!("读取 token 文件失败: {}", path.display()))?,
        _ => anyhow::bail!("请提供 --token 或 --token-file"),
    };
    let tunnel_token = TunnelToken::parse(&token_str)?;
    let secret = tunnel_token.secret()?;
    info!(
        tunnel_id = %tunnel_token.tunnel_id,
        account_tag = %tunnel_token.account_tag,
        "token 解析成功"
    );

    // 优雅退出宽限期（官方 --grace-period，默认 30s）。
    let grace = config::parse_go_duration(&args.grace_period)
        .unwrap_or_else(|e| {
            warn!(error = %e, "非法的 --grace-period，使用默认 30s");
            std::time::Duration::from_secs(30)
        });
    info!(grace_secs = grace.as_secs(), "优雅退出宽限期");

    // 路由由 Cloudflare 控制台管理：edge 注册成功后会推送 ingress 配置。
    let store = Arc::new(ConfigStore::new());

    let regions: Vec<Vec<SocketAddr>> = match &args.edge {
        Some(edge) => vec![discovery::resolve_override(edge).await?],
        None => {
            if let Some(endpoint) = &tunnel_token.endpoint {
                info!(%endpoint, "token 中携带 endpoint，仍使用 SRV 发现结果");
            }
            discovery::discover_edges(args.region.as_deref()).await?
        }
    };

    let protocol = match args.protocol.as_str() {
        "quic" => supervisor::Protocol::Quic,
        "http2" => supervisor::Protocol::Http2,
        _ => supervisor::Protocol::Auto,
    };
    let registered_conns: metrics::RegisteredConns = Arc::new(AtomicUsize::new(0));
    let pool = discovery::EdgePool::new(regions);
    // 官方：请求的 HA 连接数超过可用 edge 地址数时封顶。
    let n = discovery::cap_ha(args.ha_connections as usize, pool.total());
    if n < args.ha_connections as usize {
        info!(requested = args.ha_connections, available = pool.total(), "请求的 HA 连接数超过可用 edge 地址数，已封顶");
    }
    let (startup_tx, mut startup_rx) = tokio::sync::watch::channel(supervisor::Startup::Pending);
    let shared = Arc::new(supervisor::Shared {
        startup: startup_tx,
        pool,
        token: tunnel_token,
        secret,
        config: store,
        protocol,
        registered_conns: registered_conns.clone(),
        grace,
    });

    // metrics / 健康检查端点（官方 --metrics）：GET /metrics /ready /health。
    let metrics_addr = args.metrics.clone();
    let metrics_registered = registered_conns.clone();
    tokio::spawn(async move {
        if let Err(e) = metrics::serve(&metrics_addr, metrics_registered).await {
            warn!(error = format!("{e:#}"), "metrics 端点启动失败");
        }
    });

    let local = LocalSet::new();
    local
        .run_until(async move {
            let shutdown = CancellationToken::new();
            // 官方流程：先只起 0 号连接，等它注册成功再按间隔起其余 HA 连接，
            // 并沿用 0 号实际成功的协议；0 号被 edge 明确拒绝（不可重试）则直接退出。
            let mut handles = vec![tokio::task::spawn_local(
                supervisor::run_connection(0, shared.clone(), shutdown.clone(), false)
                    .instrument(tracing::info_span!("conn", idx = 0)),
            )];
            // 退出信号可能在启动阶段就到达：记下来，避免后面再等一次信号。
            let mut signaled = false;
            let ready = tokio::select! {
                r = startup_rx.wait_for(|s| *s != supervisor::Startup::Pending) => r.ok().map(|s| s.clone()),
                _ = wait_for_signal() => { signaled = true; None }
            };
            match ready {
                Some(supervisor::Startup::Ready { quic }) => {
                    for idx in 1..n {
                        tokio::select! {
                            _ = tokio::time::sleep(supervisor::STAGGER) => {}
                            _ = wait_for_signal() => { signaled = true; break; }
                        }
                        handles.push(tokio::task::spawn_local(
                            supervisor::run_connection(idx, shared.clone(), shutdown.clone(), !quic)
                                .instrument(tracing::info_span!("conn", idx)),
                        ));
                    }
                    info!(connections = handles.len(), "已启动隧道连接");
                }
                Some(supervisor::Startup::Fatal(msg)) => {
                    shutdown.cancel();
                    anyhow::bail!("首条隧道连接注册被拒绝，不再重试: {msg}");
                }
                _ => {} // 启动阶段收到退出信号，直接走注销流程。
            }

            if !signaled {
                wait_for_signal().await;
            }
            info!("收到退出信号，正在注销全部连接");
            shutdown.cancel();
            // 每条连接注销后会等在途请求清零（最多 grace），这里留出注销 RPC 的额外余量。
            if tokio::time::timeout(
                grace + std::time::Duration::from_secs(15),
                futures::future::join_all(handles),
            )
            .await
            .is_err()
            {
                warn!("等待注销超时，强制退出");
            }
            Ok(())
        })
        .await
}

async fn wait_for_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
