//! 极简 metrics / 健康检查端点（对齐官方 `--metrics`）。
//!
//! 官方 cloudflared 通过 `--metrics localhost:20241` 暴露 Prometheus `/metrics`
//! 与就绪探针 `/ready`、`/health`，供 systemd / K8s 探活。这里用无依赖的
//! 最小 HTTP/1.1 实现同名单；同时承载优雅退出的在途流计数。

use anyhow::Result;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::info;

/// 累计处理的数据流（HTTP/WebSocket/TCP 隧道）请求数。
pub static REQUESTS_TOTAL: AtomicU64 = AtomicU64::new(0);
/// 累计回 502/5xx 的次数。
pub static ERRORS_TOTAL: AtomicU64 = AtomicU64::new(0);
/// 当前在途数据流数量：优雅退出时等它清零。
pub static INFLIGHT: AtomicUsize = AtomicUsize::new(0);

pub fn stream_enter() {
    INFLIGHT.fetch_add(1, Ordering::Relaxed);
    REQUESTS_TOTAL.fetch_add(1, Ordering::Relaxed);
}

pub fn stream_exit() {
    INFLIGHT.fetch_sub(1, Ordering::Relaxed);
}

pub fn track_error() {
    ERRORS_TOTAL.fetch_add(1, Ordering::Relaxed);
}

/// 已注册的隧道连接数（供 /ready 判断）。
pub type RegisteredConns = Arc<AtomicUsize>;

/// 阻塞直到在途流清零或宽限期用完；返回是否清零。
pub async fn wait_inflight_drain(grace: std::time::Duration) -> bool {
    let deadline = tokio::time::Instant::now() + grace;
    while INFLIGHT.load(Ordering::Relaxed) > 0 {
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    true
}

/// 启动 metrics/health 端点。`addr` 形如 `127.0.0.1:20241`。
pub async fn serve(addr: &str, registered: RegisteredConns) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    info!(%addr, "metrics/health 端点已启动 (GET /metrics /ready /health)");
    loop {
        let (mut sock, _) = listener.accept().await?;
        let registered = registered.clone();
        tokio::spawn(async move {
            let _ = handle_conn(&mut sock, registered).await;
            let _ = sock.shutdown().await;
        });
    }
}

async fn handle_conn(sock: &mut tokio::net::TcpStream, registered: RegisteredConns) -> std::io::Result<()> {
    // 读请求头（限制 8KB），取请求行判定路径。
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = sock.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 8192 {
            break;
        }
    }
    let head = String::from_utf8_lossy(&buf);
    let mut parts = head.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");

    let (status, body) = match (method, path) {
        ("GET", p) if p.starts_with("/ready") => {
            if registered.load(Ordering::Relaxed) > 0 {
                ("200 OK", "ready\n".to_string())
            } else {
                ("503 Service Unavailable", "no registered tunnel connections\n".to_string())
            }
        }
        ("GET", p) if p.starts_with("/health") => ("200 OK", "ok\n".to_string()),
        ("GET", p) if p.starts_with("/metrics") => ("200 OK", render_metrics()),
        ("GET", _) => ("404 Not Found", "not found\n".to_string()),
        _ => ("405 Method Not Allowed", "method not allowed\n".to_string()),
    };
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    sock.write_all(resp.as_bytes()).await
}

fn render_metrics() -> String {
    format!(
        "# HELP cloudflared_tunnel_total_requests Total number of requests proxied through the tunnel.\n\
         # TYPE cloudflared_tunnel_total_requests counter\n\
         cloudflared_tunnel_total_requests {}\n\
         # HELP cloudflared_tunnel_total_errors Total number of requests that ended in an error response.\n\
         # TYPE cloudflared_tunnel_total_errors counter\n\
         cloudflared_tunnel_total_errors {}\n\
         # HELP cloudflared_tunnel_active_streams Number of in-flight request streams.\n\
         # TYPE cloudflared_tunnel_active_streams gauge\n\
         cloudflared_tunnel_active_streams {}\n",
        REQUESTS_TOTAL.load(Ordering::Relaxed),
        ERRORS_TOTAL.load(Ordering::Relaxed),
        INFLIGHT.load(Ordering::Relaxed),
    )
}
