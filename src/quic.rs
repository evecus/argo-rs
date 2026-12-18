use crate::config::ConfigStore;
use crate::metrics;
use crate::proxy;
use crate::rpc::Registration;
use crate::stream::QuinnDuplex;
use crate::token::TunnelToken;
use crate::tls;
use anyhow::{bail, Context, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

/// 跑一条 QUIC 隧道连接。`shutdown` 触发时注销、等在途请求收尾并返回 Ok；
/// 与 edge 断开则返回 Err，由上层负责重连。注册成功时调用一次 `on_registered`。
#[allow(clippy::too_many_arguments)]
pub async fn run(
    edge: SocketAddr,
    conn_index: u8,
    token: &TunnelToken,
    secret: &[u8],
    config: Arc<ConfigStore>,
    shutdown: CancellationToken,
    grace: Duration,
    on_registered: &dyn Fn(),
) -> Result<()> {
    let tls_config = tls::build_client_config(vec![b"argotunnel".to_vec()])?;

    // 对齐官方 connection/quic_config.go NewQUICConfig（quic/constants.go）：
    //   KeepAlivePeriod = MaxIdlePingPeriod = 1s：空连接也持续发 PING，NAT/网络
    //   切换后 5 秒内即可发现死链并重连，避免隧道"假在线"（访问 530/1033）。
    //   MaxIdleTimeout = 5s；InitialPacketSize IPv4=1232 / IPv6=1252。
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(1)));
    transport.max_idle_timeout(Some(quinn::IdleTimeout::from(quinn::VarInt::from_u32(5000))));
    transport.initial_mtu(if edge.is_ipv6() { 1252 } else { 1232 });

    let mut quic_client_config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
            .context("构造 QUIC TLS 配置失败")?,
    ));
    quic_client_config.transport_config(Arc::new(transport));

    let mut endpoint = quinn::Endpoint::client(if edge.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }.parse()?).context("创建 QUIC endpoint 失败")?;
    endpoint.set_default_client_config(quic_client_config);

    info!(%edge, "连接 Cloudflare edge (QUIC)");
    let connecting = endpoint
        .connect(edge, "quic.cftunnel.com")
        .with_context(|| format!("QUIC 拨号失败: {}", edge))?;
    // 官方 dialTimeout 约 5s：UDP 被丢弃时尽快失败，auto 模式才能及时回退 H2，
    // 否则 quinn 默认 30s 超时 × 40 edge 会让回退等待 20 分钟。
    let connection = tokio::time::timeout(Duration::from_secs(5), connecting)
        .await
        .context("QUIC 握手超时")?
        .context("QUIC 握手失败")?;

    // 官方 quicConnection.Serve：第一条双向流固定作为控制流。
    let (send, recv) = connection.open_bi().await.context("打开控制流失败")?;
    let (registration, info) = Registration::register(recv, send, token, secret, conn_index).await?;
    on_registered();
    info!(
        location = %info.location,
        connection_id = %info.uuid.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
        "隧道注册成功"
    );

    let edge_closed;
    loop {
        tokio::select! {
            stream = connection.accept_bi() => {
                let (send, recv) = match stream {
                    Ok(s) => s,
                    Err(e) => {
                        warn!(%e, "edge 关闭了 QUIC 连接");
                        edge_closed = true;
                        break;
                    }
                };
                let cfg = config.clone();
                // capnp RPC（远程配置）依赖 LocalSet，因此按签名分派的这一步在本地任务里做。
                tokio::task::spawn_local(async move {
                    if let Err(e) = handle_stream(recv, send, cfg).await {
                        warn!(error = format!("{:#}", e), "处理 edge 流失败");
                    }
                });
            }
            _ = shutdown.cancelled() => {
                info!("正在注销隧道连接");
                if let Err(e) = registration.unregister().await {
                    warn!(error = format!("{:#}", e), "注销失败");
                }
                edge_closed = false;
                break;
            }
        }
    }

    registration.shutdown().await?;

    // edge 主动断开：立即由上层重连，无需等待。
    if edge_closed {
        anyhow::bail!("与 edge 的连接已断开");
    }

    // 优雅退出（官方 --grace-period）：注销后连接保持打开，等在途请求流
    // （下载 / WebSocket）跑完再关闭连接，最多等 grace。
    let drained = metrics::wait_inflight_drain(grace).await;
    if !drained {
        warn!(grace_secs = grace.as_secs(), inflight = metrics::INFLIGHT.load(std::sync::atomic::Ordering::Relaxed), "宽限期结束仍有在途请求，强制关闭连接");
    }
    connection.close(0u32.into(), b"bye");
    endpoint.wait_idle().await;
    Ok(())
}

/// 读 6 字节签名：RPC 流 → 接收远程配置；数据流 → 转交多线程运行时做 HTTP/WebSocket 代理。
async fn handle_stream(
    mut recv: quinn::RecvStream,
    send: quinn::SendStream,
    config: Arc<ConfigStore>,
) -> Result<()> {
    let mut signature = [0u8; 6];
    recv.read_exact(&mut signature).await.context("读取流签名失败")?;
    if signature == proxy::RPC_SIGNATURE {
        return crate::rpc::serve_rpc_stream(recv, send, config).await;
    }
    if signature != proxy::DATA_SIGNATURE {
        bail!("未知的流协议签名");
    }
    // 数据流可能长时间存活（WebSocket），放到多线程运行时，避免占用单线程 LocalSet。
    tokio::spawn(async move {
        if let Err(e) = proxy::serve_data_stream(QuinnDuplex::new(recv, send), config).await {
            warn!(error = format!("{:#}", e), "处理数据流转代理请求失败");
        }
    });
    Ok(())
}
