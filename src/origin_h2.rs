//! origin 的 HTTP/2 回源传输（官方 originRequest.http2Origin → Go ForceAttemptHTTP2）。
//!
//! 官方语义：Go http.Transport 开启 ForceAttemptHTTP2 后，**仅 HTTPS 回源**
//! 经 TLS ALPN 协商出 h2（明文回源仍是 HTTP/1.1），本模块保持一致——只有
//! tls.is_some() 且 http2Origin=true 时才走这里。
//!
//! 与 HTTP/1.1 传输的差异：
//! - 一条 h2 连接多路复用所有并发请求，按 (endpoint, TLS 指纹) 缓存连接句柄；
//! - 请求体/响应体天然分帧（DATA 帧），chunked 概念不存在，Edge 的
//!   chunked 请求体直接透传原始字节到流 EOF；
//! - 请求头经 HPACK 编码，天然免疫 CR/LF 注入（非法头名/头值直接跳过）。

use crate::config::{OriginSettings, OriginTls};
use crate::origin::{self, OriginHead, PoolKey};
use anyhow::{Context, Result};
use bytes::{Buf, Bytes};
use std::collections::HashMap;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Mutex, OnceLock};
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tracing::debug;

type SendRequest = h2::client::SendRequest<Bytes>;
type SendStream = h2::SendStream<Bytes>;
type RecvStream = h2::RecvStream;

/// h2 连接句柄池：每 (endpoint, TLS) 一条多路复用连接，记录空闲起点用于超时淘汰。
struct H2Pool {
    handles: Mutex<HashMap<PoolKey, (SendRequest, std::time::Instant)>>,
}

impl H2Pool {
    fn global() -> &'static Self {
        static POOL: OnceLock<H2Pool> = OnceLock::new();
        POOL.get_or_init(|| H2Pool {
            handles: Mutex::new(HashMap::new()),
        })
    }
}

/// 获取一条可用的 h2 origin 连接句柄：优先复用池内连接（ready() 校验活性），
/// 失效或超期则重建并驱动连接任务。SendRequest 可克隆并发送多个并发请求。
async fn acquire_handle(
    endpoint: &crate::proxy::OriginEndpoint,
    tls: Option<&OriginTls>,
    settings: &OriginSettings,
) -> Result<SendRequest> {
    let key = endpoint.pool_key(tls);
    let pool = H2Pool::global();

    // 尝试复用池内句柄；ready() 返回错误说明连接已死。
    let existing = pool.handles.lock().unwrap().get(&key).cloned();
    if let Some((handle, idle_since)) = existing {
        if idle_since.elapsed() < settings.keep_alive_timeout {
            match handle.clone().ready().await {
                Ok(ready) => {
                    let _ = ready;
                    return Ok(handle);
                }
                Err(e) => {
                    debug!(error = format!("{e}"), "复用的 h2 origin 连接已失效，重建连接");
                }
            }
        }
        pool.handles.lock().unwrap().remove(&key);
    }

    let (send_request, connection) = connect_h2(endpoint, tls, settings).await?;
    // h2 连接必须被持续 poll 才能收发帧；放到独立任务驱动直至连接关闭。
    tokio::spawn(async move {
        let conn = connection;
        if let Err(e) = conn.await {
            debug!(error = format!("{e}"), "h2 origin 连接驱动结束");
        }
    });
    let ready = send_request
        .clone()
        .ready()
        .await
        .context("h2 origin 连接建立后不可发送")?;
    let _ = ready;
    pool.handles
        .lock()
        .unwrap()
        .insert(key, (send_request.clone(), std::time::Instant::now()));
    Ok(send_request)
}

/// 建立 h2 origin 连接：TCP/unix 原始连接复用 origin.rs 的超时/keepalive 逻辑，
/// TLS ALPN 协商 h2（对齐 Go ForceAttemptHTTP2），然后 h2 握手。
async fn connect_h2(
    endpoint: &crate::proxy::OriginEndpoint,
    tls: Option<&OriginTls>,
    settings: &OriginSettings,
) -> Result<(SendRequest, h2::client::Connection<origin::RawOriginStream, Bytes>)> {
    let raw = match endpoint {
        crate::proxy::OriginEndpoint::Tcp { host, port } => {
            origin::connect_raw(host, *port, tls, settings).await?
        }
        crate::proxy::OriginEndpoint::Unix { path } => {
            origin::connect_unix_raw(path, tls, settings).await?
        }
    };
    let raw = if let Some(tls) = tls {
        // Go transport 的 ForceAttemptHTTP2 经 ALPN 协商；显式要求 h2。
        let name_for_sni = match endpoint {
            crate::proxy::OriginEndpoint::Tcp { host, .. } => host.clone(),
            crate::proxy::OriginEndpoint::Unix { path } => path.clone(),
        };
        let config = origin::tls_config(tls, &["h2"])?;
        let connector = tokio_rustls::TlsConnector::from(config);
        let name = tls.server_name.as_deref().unwrap_or(&name_for_sni);
        let server_name = if let Ok(ip) = name.parse::<IpAddr>() {
            rustls::pki_types::ServerName::from(ip)
        } else {
            rustls::pki_types::ServerName::try_from(name.to_string())
                .with_context(|| format!("非法的 origin ServerName: {name}"))?
        };
        let tls_stream = tokio::time::timeout(settings.tls_timeout, connector.connect(server_name.to_owned(), raw))
            .await
            .map_err(|_| anyhow::anyhow!("origin TLS 握手超时 ({}s)", settings.tls_timeout.as_secs()))?
            .context("origin TLS 握手失败")?;
        Box::new(tls_stream) as origin::RawOriginStream
    } else {
        raw
    };
    h2::client::handshake(raw)
        .await
        .context("origin HTTP/2 握手失败")
}

/// 请求体写入端：把 tokio AsyncWrite 语义适配到 h2 SendStream（尊重流控）。
pub struct H2BodyWriter {
    inner: SendStream,
}

impl AsyncWrite for H2BodyWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        this.inner.reserve_capacity(buf.len());
        loop {
            match this.inner.poll_capacity(cx) {
                Poll::Ready(Some(Ok(cap))) => {
                    if cap == 0 {
                        continue;
                    }
                    let take = cap.min(buf.len());
                    if let Err(e) = this.inner.send_data(Bytes::copy_from_slice(&buf[..take]), false) {
                        return Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, e)));
                    }
                    return Poll::Ready(Ok(take));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, e)))
                }
                // 连接关闭，流不再有容量。
                Poll::Ready(None) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "h2 origin 流已关闭",
                    )))
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// 请求体结束：发送空 DATA（end_of_stream=true）标记 EOS。
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if let Err(e) = this.inner.send_data(Bytes::new(), true) {
            return Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, e)));
        }
        Poll::Ready(Ok(()))
    }
}

/// 响应体读取端：h2 RecvStream → tokio AsyncRead，内部正确释放流控容量。
pub struct H2Body {
    inner: RecvStream,
    pending: Bytes,
    done: bool,
}

impl AsyncRead for H2Body {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.pending.is_empty() {
                let n = buf.remaining().min(this.pending.len());
                buf.put_slice(&this.pending[..n]);
                this.pending.advance(n);
                return Poll::Ready(Ok(()));
            }
            if this.done {
                return Poll::Ready(Ok(()));
            }
            match this.inner.poll_data(cx) {
                Poll::Ready(Some(Ok(data))) => {
                    if data.is_empty() {
                        continue;
                    }
                    // 必须释放收到的容量，否则对端发送流控会被耗尽。
                    let _ = this.inner.flow_control().release_capacity(data.len());
                    this.pending = data;
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, e)))
                }
                Poll::Ready(None) => {
                    this.done = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// 请求头到 origin 前需要剔除的头（hop-by-hop 与 HTTP/1.1 分帧控制，
/// h2 上 Transfer-Encoding/Expect: 100-continue 均无意义）。
fn is_skipped_header(lower: &str) -> bool {
    matches!(
        lower,
        "host"
            | "content-length"
            | "expect"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "transfer-encoding"
            | "upgrade"
            | "te"
            | "trailer"
            | ":authority"
            | ":method"
            | ":path"
            | ":scheme"
    )
}

fn sanitize_header(s: &str) -> String {
    s.chars().filter(|c| *c != '\r' && *c != '\n').collect()
}

/// 发送请求头，返回（请求体写入端, 响应 Future）。
/// content_length：None 表示无 Content-Length（chunked/EOF 请求体按流结束界定）。
#[allow(clippy::too_many_arguments)]
pub async fn send_request(
    endpoint: &crate::proxy::OriginEndpoint,
    tls: Option<&OriginTls>,
    settings: &OriginSettings,
    method: &str,
    path_and_query: &str,
    host: &str,
    headers: &[(String, String)],
    content_length: Option<u64>,
) -> Result<(H2BodyWriter, h2::client::ResponseFuture)> {
    let mut handle = acquire_handle(endpoint, tls, settings).await?;

    let method = http::Method::from_bytes(method.as_bytes())
        .with_context(|| format!("非法的请求方法: {method}"))?;
    // 绝对形式 URI 让 h2 发出 :authority = origin host（gRPC 依赖它）。
    let scheme = if tls.is_some() { "https" } else { "http" };
    let path = if path_and_query.starts_with('/') {
        path_and_query.to_string()
    } else {
        format!("/{path_and_query}")
    };
    let uri = http::Uri::builder()
        .scheme(scheme)
        .authority(host)
        .path_and_query(path)
        .build()
        .context("构造 origin 请求 URI 失败")?;

    let mut builder = http::Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        let name = sanitize_header(name);
        let value = sanitize_header(value);
        let lower = name.to_ascii_lowercase();
        if is_skipped_header(&lower) {
            continue;
        }
        let (Ok(name), Ok(value)) = (
            http::HeaderName::from_bytes(name.as_bytes()),
            http::HeaderValue::from_bytes(value.as_bytes()),
        ) else {
            debug!(name = %lower, "请求头非法，已跳过");
            continue;
        };
        builder = builder.header(name, value);
    }
    if let Some(n) = content_length {
        builder = builder.header("content-length", n.to_string());
    }
    let request = builder.body(()).context("构造 origin 请求失败")?;

    let (response_fut, send_stream) = handle
        .send_request(request, content_length.is_none())
        .context("发送 origin h2 请求失败")?;
    Ok((H2BodyWriter { inner: send_stream }, response_fut))
}

/// 等待 origin 响应，输出与 HTTP/1.1 路径同构的 OriginHead + 流式 body。
pub async fn wait_response(response_fut: h2::client::ResponseFuture) -> Result<(OriginHead, H2Body)> {
    let response = response_fut
        .await
        .context("等待 origin h2 响应失败")?;
    let status = response.status().as_u16();
    let headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .filter_map(|(name, value)| {
            let name = name.as_str().to_string();
            let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
            Some((name, value))
        })
        .collect();
    debug!(status, headers = headers.len(), "收到 origin h2 响应头");
    Ok((OriginHead { status, version: 11, headers }, H2Body {
        inner: response.into_body(),
        pending: Bytes::new(),
        done: false,
    }))
}

/// chunked / EOF 请求体的 h2 透传：读到 EOF 为止写原始字节（h2 无 chunked 概念）。
pub async fn forward_body_until_eof<R, W>(reader: &mut R, writer: &mut W) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = tokio::io::AsyncReadExt::read(reader, &mut buf)
            .await
            .context("读取 edge 请求体失败")?;
        if n == 0 {
            break;
        }
        writer
            .write_all(&buf[..n])
            .await
            .context("发送请求体到 origin 失败")?;
    }
    Ok(())
}
