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
mod local;
mod h2io;
mod metrics;
mod netproxy;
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
use tracing::{error, info, warn};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Token,
    Local,
    Quick,
}

#[derive(Parser, Debug)]
#[command(name = "argo-rs", version, about = "精简版 Cloudflare Tunnel 客户端")]
struct Args {
    /// 官方 Cloudflare Tunnel token（与 --token-file 二选一）
    #[arg(long)]
    token: Option<String>,
    /// 从文件读取 token
    #[arg(long)]
    token_file: Option<PathBuf>,
    /// 本地配置文件（官方 config.yml 格式）；省略时在 ~/.cloudflared、/etc/cloudflared 等默认目录查找
    #[arg(long)]
    config: Option<PathBuf>,
    /// 凭据文件（官方 <TunnelID>.json），本地配置文件模式使用；省略时按 config.yml 推断
    #[arg(long)]
    credentials_file: Option<PathBuf>,
    /// 单条回源地址（如 http://localhost:8080）。无 token 且无配置文件隧道时启动 Quick Tunnel；
    /// 本地配置文件模式下，仅当配置里没有 ingress 时作为兜底回源
    #[arg(long)]
    url: Option<String>,
    /// Quick Tunnel 申请服务地址（官方 --quick-service）
    #[arg(long, default_value = local::DEFAULT_QUICK_SERVICE)]
    quick_service: String,
    /// 指定 edge region，例如 us
    #[arg(long)]
    region: Option<String>,
    /// 手动指定 edge 地址 host:port，跳过 SRV 发现
    #[arg(long)]
    edge: Option<String>,
    /// 边缘传输协议：auto（QUIC 优先，失败按连接回退 HTTP/2，冷却期后重试 QUIC，默认）、quic、http2
    #[arg(long, value_parser = ["auto", "quic", "http2"])]
    protocol: Option<String>,
    /// 到 edge 的并行隧道连接数（官方默认 4）
    #[arg(long, value_parser = clap::value_parser!(u8).range(1..=8))]
    ha_connections: Option<u8>,
    /// metrics/健康检查端点监听地址（官方 --metrics 默认 localhost:20241）
    #[arg(long)]
    metrics: Option<String>,
    /// 优雅退出宽限期：注销后等在途请求跑完的时间（官方 --grace-period 默认 30s）
    #[arg(long)]
    grace_period: Option<String>,
    /// 日志级别（trace/debug/info/warn/error 或 EnvFilter 表达式，默认 info；
    /// 也可用环境变量 RUST_LOG 指定，优先级：命令行 > 配置文件 > RUST_LOG > info）
    #[arg(long)]
    loglevel: Option<String>,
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

#[tokio::main]
async fn main() -> Result<()> {
    let result = run().await;
    // 所有致命错误统一以 ERROR 级别记录（此前只能看到 Rust 运行时的无级别
    // "Error: ..." 输出，按日志级别过滤时会漏掉）。日志初始化之前的错误
    // （如配置文件解析失败）仍只能由运行时打印，因为此时尚无 subscriber。
    if let Err(e) = &result {
        error!(error = format!("{e:#}"), "argo-rs 致命错误，进程退出");
    }
    result
}

// 不再限制 worker 线程数：默认按可用 CPU 核数创建 tokio worker，
// 大流量场景下 HTTP/WebSocket 代理任务可以充分并行。
async fn run() -> Result<()> {
    let args = Args::parse();

    // ── 运行模式：token / 本地配置文件 / Quick Tunnel ──
    // 先解析配置文件（此时日志还没初始化，出错直接返回），再按「命令行 > 配置文件 > 默认值」合并设置。
    let token_given = args.token.is_some() || args.token_file.is_some();
    let cfg: Option<local::LocalConfig> = if token_given {
        None
    } else {
        match &args.config {
            Some(p) => Some(local::LocalConfig::load(p)?),
            None => local::find_default_config()
                .map(|p| local::LocalConfig::load(&p))
                .transpose()?,
        }
    };
    let cfg_has_tunnel = cfg.as_ref().is_some_and(|c| c.tunnel.is_some() || c.credentials_file.is_some())
        || args.credentials_file.is_some();
    let mode = if token_given {
        Mode::Token
    } else if cfg_has_tunnel {
        Mode::Local
    } else if args.url.is_some() {
        Mode::Quick
    } else {
        anyhow::bail!(
            "请提供 --token / --token-file，或 --config（官方 config.yml + 凭据文件），或 --url 启动 Quick Tunnel"
        );
    };
    let pick = |cli: &Option<String>, f: fn(&local::LocalConfig) -> Option<String>| -> Option<String> {
        cli.clone().or_else(|| cfg.as_ref().and_then(f))
    };
    // 优先级：--loglevel > config.yml > RUST_LOG > info。
    // 旧实现把 loglevel 兜底成 "info" 后 EnvFilter::try_new 永远成功，导致 RUST_LOG 形同虚设。
    let loglevel = pick(&args.loglevel, |c| c.loglevel.clone())
        .or_else(|| std::env::var("RUST_LOG").ok().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| "info".into());
    let logfile = args.logfile.clone().or_else(|| cfg.as_ref().and_then(|c| c.logfile.clone()));
    let protocol_str = pick(&args.protocol, |c| c.protocol.clone()).unwrap_or_else(|| "auto".into());
    let region = pick(&args.region, |c| c.region.clone());
    let metrics_addr = pick(&args.metrics, |c| c.metrics.clone()).unwrap_or_else(|| "127.0.0.1:20241".into());
    let grace_str = pick(&args.grace_period, |c| c.grace_period.clone()).unwrap_or_else(|| "30s".into());
    // Quick Tunnel 只用 1 条连接（官方：不应用于生产）。
    let ha_connections = if mode == Mode::Quick {
        1
    } else {
        args.ha_connections.or(cfg.as_ref().and_then(|c| c.ha_connections)).unwrap_or(4)
    };

    // 日志：级别用 --loglevel（或 RUST_LOG），--logfile 重定向到文件。
    let filter = tracing_subscriber::EnvFilter::try_new(&loglevel)
        .or_else(|_| tracing_subscriber::EnvFilter::try_from_default_env())
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    // 禁用 ANSI 颜色：stderr 被 systemd/journald 捕获时，颜色转义符会让
    // journalctl 把整行日志折叠成 "[182B blob data]"（tracing-subscriber 的
    // ANSI 开关只看 NO_COLOR，不检测是否终端）。
    let builder = tracing_subscriber::fmt().with_env_filter(filter).with_ansi(false);
    match &logfile {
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

    let mut startup_ingress: Option<serde_json::Value> = None;
    let tunnel_token = match mode {
        Mode::Token => {
            if args.config.is_some() {
                warn!("已提供 token，--config 被忽略（路由由控制台下发）");
            }
            let token_str = match (&args.token, &args.token_file) {
                (Some(t), _) => t.clone(),
                (None, Some(path)) => std::fs::read_to_string(path)
                    .with_context(|| format!("读取 token 文件失败: {}", path.display()))?,
                _ => unreachable!("token 模式必有 token"),
            };
            let t = TunnelToken::parse(&token_str)?;
            info!(tunnel_id = %t.tunnel_id, account_tag = %t.account_tag, "token 解析成功");
            t
        }
        Mode::Local => {
            let c = cfg.as_ref().expect("本地模式必有配置");
            if let Some(p) = args.config.as_ref().or(Some(&c.path)).filter(|p| !p.as_os_str().is_empty()) {
                info!(config = %p.display(), "使用本地配置文件");
            }
            let cred_path = c.find_credentials(args.credentials_file.as_deref())?;
            let t = local::load_credentials(&cred_path)?;
            if let Some(id) = &c.tunnel {
                if id.parse::<uuid::Uuid>().ok() != Some(t.tunnel_id) {
                    anyhow::bail!("配置文件 tunnel ({id}) 与凭据文件里的 TunnelID ({}) 不一致", t.tunnel_id);
                }
            }
            info!(tunnel_id = %t.tunnel_id, credentials = %cred_path.display(), "凭据读取成功（本地配置模式）");
            startup_ingress = c.ingress_json.clone().or_else(|| args.url.as_deref().map(local::single_origin_ingress));
            if startup_ingress.is_none() {
                warn!("配置里没有 ingress 且未指定 --url：未收到 edge 配置前，所有请求返回 503");
            }
            t
        }
        Mode::Quick => {
            let url = args.url.as_deref().expect("quick 模式必有 --url");
            info!("{}", local::DISCLAIMER);
            info!(service = %args.quick_service, "正在 trycloudflare.com 申请 Quick Tunnel…");
            let q = local::provision_quick_tunnel(&args.quick_service).await?;
            info!("Quick Tunnel 已创建（可能需要几秒才能访问）: {}", q.url());
            info!(origin = %url, "回源地址");
            startup_ingress = Some(local::single_origin_ingress(url));
            q.token
        }
    };
    let secret = tunnel_token.secret()?;

    // 优雅退出宽限期（官方 --grace-period，默认 30s）。
    let grace = config::parse_go_duration(&grace_str)
        .unwrap_or_else(|e| {
            warn!(error = %e, "非法的 --grace-period，使用默认 30s");
            std::time::Duration::from_secs(30)
        });
    info!(grace_secs = grace.as_secs(), "优雅退出宽限期");

    // 路由由 Cloudflare 控制台管理：edge 注册成功后会推送 ingress 配置。
    let store = Arc::new(ConfigStore::new());
    if let Some(ing) = &startup_ingress {
        // 本地配置 / --url：版本 0 先于任何 edge 推送（官方远程版本从 1 起，远程托管隧道仍以远程为准）。
        let (_, err) = store.update(0, &serde_json::to_vec(ing)?);
        if let Some(e) = err {
            anyhow::bail!("ingress 配置无效: {e}");
        }
    }

    let regions: Vec<Vec<SocketAddr>> = match &args.edge {
        Some(edge) => vec![discovery::resolve_override(edge).await?],
        None => {
            if let Some(endpoint) = &tunnel_token.endpoint {
                info!(%endpoint, "token 中携带 endpoint，仍使用 SRV 发现结果");
            }
            discovery::discover_edges(region.as_deref()).await?
        }
    };

    let protocol = match protocol_str.as_str() {
        "quic" => supervisor::Protocol::Quic,
        "http2" => supervisor::Protocol::Http2,
        _ => supervisor::Protocol::Auto,
    };
    let registered_conns: metrics::RegisteredConns = Arc::new(AtomicUsize::new(0));
    let pool = discovery::EdgePool::new(regions);
    // 官方：请求的 HA 连接数超过可用 edge 地址数时封顶。
    let n = discovery::cap_ha(ha_connections as usize, pool.total());
    if n < ha_connections as usize {
        info!(requested = ha_connections, available = pool.total(), "请求的 HA 连接数超过可用 edge 地址数，已封顶");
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
        region: region.clone(),
        edge_override: args.edge.clone(),
        last_rediscover: Mutex::new(None),
    });

    // metrics / 健康检查端点（官方 --metrics）：GET /metrics /ready /health。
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
