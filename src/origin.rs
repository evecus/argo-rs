//! origin 连接池与响应流式转发。
//!
//! 对齐官方 cloudflared ingress/origin_service.go 的 newHTTPTransport 语义：
//! HTTP/1.1 keep-alive 连接池（MaxIdleConns=100，IdleConnTimeout=90s），响应体
//! 不整段缓冲，按 Content-Length / chunked / EOF 三种分帧逐块回传 edge。
//! 连接/读头均带超时（官方 connectTimeout=30s、tlsTimeout=10s、tcpKeepAlive=30s）。

use crate::config::{OriginSettings, OriginTls};
use crate::proxy::read_response_head;
use anyhow::{bail, Context, Result};
use futures::AsyncWriteExt as FuturesWriteExt;
use std::collections::HashMap;
use std::io::Cursor;
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as TokioReadExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tracing::debug;

/// 对齐官方默认：keepAliveConnections=100。
const MAX_IDLE_PER_HOST: usize = 100;
/// 流式回传 edge 的块大小。
const STREAM_CHUNK: usize = 16 * 1024;
/// 读响应头超时（官方 http.Transport 未单列，取 connectTimeout 的量级兜底）。
pub const RESPONSE_HEADER_TIMEOUT: Duration = Duration::from_secs(30);

/// 一条到 origin 的 HTTP/1.1 连接：writer 直写 socket，reader 带缓冲读响应。
/// 读写两半指向同一 socket（明文 TCP 用 into_split，TLS 用 tokio::io::split），
/// 响应体读完后可整体回池复用。boxed trait 统一明文与 rustls 两条路径。
pub struct OriginConn {
    pub writer: Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
    pub reader: BufReader<Box<dyn tokio::io::AsyncRead + Unpin + Send>>,
}

type BoxedRead = Box<dyn tokio::io::AsyncRead + Unpin + Send>;
type BoxedWrite = Box<dyn tokio::io::AsyncWrite + Unpin + Send>;

fn split_stream<S>(stream: S) -> (BufReader<Box<dyn tokio::io::AsyncRead + Unpin + Send>>, Box<dyn tokio::io::AsyncWrite + Unpin + Send>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (read_half, write_half) = tokio::io::split(stream);
    (
        BufReader::new(Box::new(read_half) as BoxedRead),
        Box::new(write_half) as BoxedWrite,
    )
}

/// 原始 origin 连接流（TCP 或 TLS 包裹后的整条流），HTTP/1.1 与 h2 两种传输共用。
pub(crate) trait RawStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send> RawStream for T {}
pub(crate) type RawOriginStream = Box<dyn RawStream + Unpin>;

/// 建立到 TCP origin 的原始连接（带 connectTimeout / TCP keepalive / TLS 握手超时）。
pub(crate) async fn connect_raw(host: &str, port: u16, tls: Option<&OriginTls>, settings: &OriginSettings) -> Result<RawOriginStream> {
    let stream = match tokio::time::timeout(settings.connect_timeout, TcpStream::connect((host, port))).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(anyhow::Error::new(e).context(format!("连接 origin {host}:{port} 失败"))),
        Err(_) => anyhow::bail!("连接 origin {host}:{port} 超时 ({}s)", settings.connect_timeout.as_secs()),
    };
    configure_socket(&stream, settings);
    match tls {
        None => Ok(Box::new(stream)),
        Some(tls) => Ok(Box::new(tls_handshake(stream, host, tls, settings.tls_timeout).await?)),
    }
}

/// 建立到 unix socket origin 的原始连接。
pub(crate) async fn connect_unix_raw(path: &str, tls: Option<&OriginTls>, settings: &OriginSettings) -> Result<RawOriginStream> {
    let stream = match tokio::time::timeout(settings.connect_timeout, tokio::net::UnixStream::connect(path)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(anyhow::Error::new(e).context(format!("连接 unix socket {path} 失败"))),
        Err(_) => anyhow::bail!("连接 unix socket {path} 超时 ({}s)", settings.connect_timeout.as_secs()),
    };
    match tls {
        None => Ok(Box::new(stream)),
        Some(tls) => Ok(Box::new(tls_handshake(stream, path, tls, settings.tls_timeout).await?)),
    }
}

impl OriginConn {
    /// 连接到 origin（带 connectTimeout 与 TCP keepalive）。
    pub async fn connect(host: &str, port: u16, tls: Option<&OriginTls>, settings: &OriginSettings) -> Result<Self> {
        let stream = match tokio::time::timeout(settings.connect_timeout, TcpStream::connect((host, port))).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(anyhow::Error::new(e).context(format!("连接 origin {host}:{port} 失败"))),
            Err(_) => anyhow::bail!("连接 origin {host}:{port} 超时 ({}s)", settings.connect_timeout.as_secs()),
        };
        configure_socket(&stream, settings);

        match tls {
            None => {
                let (reader, writer) = split_stream(stream);
                Ok(Self { writer, reader })
            }
            Some(tls) => {
                let (reader, writer) = split_stream(
                    tls_handshake(stream, host, tls, settings.tls_timeout).await?,
                );
                Ok(Self { writer, reader })
            }
        }
    }

    /// 连接到本地 unix socket origin（官方 newUnixSocketService）。
    pub async fn connect_unix(path: &str, tls: Option<&OriginTls>, settings: &OriginSettings) -> Result<Self> {
        let stream = match tokio::time::timeout(settings.connect_timeout, tokio::net::UnixStream::connect(path)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(anyhow::Error::new(e).context(format!("连接 unix socket {path} 失败"))),
            Err(_) => anyhow::bail!("连接 unix socket {path} 超时 ({}s)", settings.connect_timeout.as_secs()),
        };
        match tls {
            None => {
                let (reader, writer) = split_stream(stream);
                Ok(Self { writer, reader })
            }
            Some(tls) => {
                let (reader, writer) = split_stream(
                    tls_handshake(stream, path, tls, settings.tls_timeout).await?,
                );
                Ok(Self { writer, reader })
            }
        }
    }
}

/// TCP keepalive（官方 tcpKeepAlive 默认 30s）+ 关闭 Nagle。
fn configure_socket(stream: &TcpStream, settings: &OriginSettings) {
    let _ = stream.set_nodelay(true);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(settings.tcp_keep_alive)
        .with_interval(settings.tcp_keep_alive);
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive);
}

async fn tls_handshake<S>(
    stream: S,
    name_for_sni: &str,
    tls: &OriginTls,
    timeout: Duration,
) -> Result<tokio_rustls::client::TlsStream<S>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let config = tls_config(tls, &["http/1.1"])?;
    let connector = TlsConnector::from(config);
    let name = tls.server_name.as_deref().unwrap_or(name_for_sni);
    let server_name = if let Ok(ip) = name.parse::<IpAddr>() {
        rustls::pki_types::ServerName::from(ip)
    } else {
        rustls::pki_types::ServerName::try_from(name.to_string())
            .with_context(|| format!("非法的 origin ServerName: {name}"))?
    };
    tokio::time::timeout(timeout, connector.connect(server_name.to_owned(), stream))
        .await
        .map_err(|_| anyhow::anyhow!("origin TLS 握手超时 ({}s)", timeout.as_secs()))?
        .context("origin TLS 握手失败")
}

/// TLS ClientConfig 按参数指纹缓存，避免每条连接重建证书池。
/// alpn 决定协商协议：HTTP/1.1 传输用 ["http/1.1"]，h2 传输用 ["h2"]。
pub(crate) fn tls_config(tls: &OriginTls, alpn: &[&str]) -> Result<std::sync::Arc<rustls::ClientConfig>> {
    static CACHE: OnceLock<Mutex<HashMap<String, std::sync::Arc<rustls::ClientConfig>>>> =
        OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let fingerprint = format!("{}|{}", tls.fingerprint(), alpn.join(","));
    if let Some(config) = cache.lock().unwrap().get(&fingerprint) {
        return Ok(config.clone());
    }

    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(ca) = &tls.ca_pool {
        let pem = if ca.trim_start().starts_with("-----BEGIN") {
            ca.as_bytes().to_vec()
        } else {
            std::fs::read(ca).with_context(|| format!("读取 origin CA 池失败: {ca}"))?
        };
        let certs = rustls_pemfile::certs(&mut Cursor::new(pem))
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("解析 origin CA 池 PEM 失败")?;
        bail_if_empty(&certs, &fingerprint)?;
        for cert in certs {
            roots.add(cert).context("写入 origin CA 池失败")?;
        }
    }

    let builder = rustls::ClientConfig::builder();
    let builder = if tls.no_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(NoCertVerifier))
    } else {
        builder.with_root_certificates(roots)
    };
    // ALPN 由调用方按传输类型给出（HTTP/1.1: http/1.1；h2: h2）。
    let mut config = builder.with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    let config = std::sync::Arc::new(config);
    cache.lock().unwrap().insert(fingerprint, config.clone());
    debug!(no_verify = tls.no_verify, "已构建 origin TLS 配置");
    Ok(config)
}

fn bail_if_empty(certs: &[rustls::pki_types::CertificateDer<'_>], fp: &str) -> Result<()> {
    if certs.is_empty() {
        bail!("origin CA 池中没有证书: {fp}");
    }
    Ok(())
}

/// 对应官方 noTLSVerify：仅跳过证书链校验，签名仍由 ring 验证。
#[derive(Debug)]
struct NoCertVerifier;

impl rustls::client::danger::ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// 连接池 key：含 TLS 指纹，明文/HTTPS 与不同 TLS 参数互不复用。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PoolKey {
    pub host: String,
    pub port: u16,
    pub tls: String,
}

impl PoolKey {
    pub fn new(host: &str, port: u16, tls: Option<&OriginTls>) -> Self {
        Self {
            host: host.to_string(),
            port,
            tls: tls.map(OriginTls::fingerprint).unwrap_or_default(),
        }
    }
}

struct PooledConn {
    conn: OriginConn,
    idle_since: std::time::Instant,
    idle_timeout: Duration,
}

/// HTTP/1.1 keep-alive 连接池，按 PoolKey 分桶。
pub struct OriginPool {
    conns: Mutex<HashMap<PoolKey, Vec<PooledConn>>>,
}

impl OriginPool {
    pub fn global() -> &'static Self {
        static POOL: OnceLock<OriginPool> = OnceLock::new();
        POOL.get_or_init(|| OriginPool {
            conns: Mutex::new(HashMap::new()),
        })
    }

    /// 取一条空闲连接；超期连接顺手丢弃。
    pub fn checkout(&self, key: &PoolKey) -> Option<OriginConn> {
        let mut conns = self.conns.lock().unwrap();
        let bucket = conns.get_mut(key)?;
        while let Some(pooled) = bucket.pop() {
            if pooled.idle_since.elapsed() < pooled.idle_timeout {
                return Some(pooled.conn);
            }
            // 超期连接直接丢弃，随 drop 关闭 socket。
        }
        None
    }

    /// 归还一条仍可复用的连接；超出每主机空闲上限时直接丢弃。
    pub fn checkin(&self, key: &PoolKey, conn: OriginConn, idle_timeout: Duration) {
        let mut conns = self.conns.lock().unwrap();
        let bucket = conns.entry(key.clone()).or_default();
        if bucket.len() >= MAX_IDLE_PER_HOST {
            return;
        }
        bucket.push(PooledConn {
            conn,
            idle_since: std::time::Instant::now(),
            idle_timeout,
        });
    }
}

/// origin 响应头：状态行 + 原始头列表（未过滤 hop-by-hop）。
pub struct OriginHead {
    pub status: u16,
    /// HTTP 版本主次号 ×10（HTTP/1.1=11，HTTP/1.0=10；h2 回源固定 11）。
    pub version: u8,
    pub headers: Vec<(String, String)>,
}

/// 读取并解析 origin 响应头（只读到头部结束符，不读 body）。
/// 带 30s 读头超时：origin 卡住不会把请求无限挂起。
pub async fn read_head(conn: &mut OriginConn) -> Result<OriginHead> {
    let head = tokio::time::timeout(RESPONSE_HEADER_TIMEOUT, read_response_head(&mut conn.reader))
        .await
        .map_err(|_| anyhow::anyhow!("读取 origin 响应头超时 ({}s)", RESPONSE_HEADER_TIMEOUT.as_secs()))??;
    parse_head(&head)
}

fn parse_head(head: &[u8]) -> Result<OriginHead> {
    let text = String::from_utf8_lossy(head);
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .context("origin 返回了非法状态行")?;
    let version = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().next())
        .and_then(|proto| proto.strip_prefix("HTTP/"))
        .map(|v| {
            let mut parts = v.split('.');
            let major: u8 = parts.next().unwrap_or("1").parse().unwrap_or(1);
            let minor: u8 = parts.next().unwrap_or("1").parse().unwrap_or(1);
            major * 10 + minor
        })
        .unwrap_or(11);
    let headers = text
        .lines()
        .skip(1)
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_string(), value.trim().to_string()))
        .collect();
    Ok(OriginHead { status, version, headers })
}

/// origin 响应体的分帧方式。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    /// 无响应体（1xx / 204 / 304 / HEAD）。
    None,
    /// Content-Length 定长。
    Length(u64),
    /// Transfer-Encoding: chunked，逐块解码转发。
    Chunked,
    /// 无分帧声明，读到 origin 关闭连接为止。
    Eof,
}

/// 根据状态码与响应头判定响应体分帧。
/// 204/304/HEAD/1xx 必须判为 None，否则 keep-alive 下按 EOF 读会挂死。
pub fn classify(head: &OriginHead, method: &str) -> Framing {
    if head.status < 200
        || head.status == 204
        || head.status == 304
        || method.eq_ignore_ascii_case("HEAD")
    {
        return Framing::None;
    }
    let mut te_chunked = false;
    let mut content_length = None;
    for (name, value) in &head.headers {
        let lower = name.to_ascii_lowercase();
        if lower == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked") {
            te_chunked = true;
        } else if lower == "content-length" {
            content_length = value.trim().parse().ok();
        }
    }
    if te_chunked {
        Framing::Chunked
    } else if let Some(n) = content_length {
        Framing::Length(n)
    } else {
        Framing::Eof
    }
}

/// 过滤 hop-by-hop 头后得到可回传 edge 的头列表。
/// content-length 仅在定长分帧或无 body（HEAD/204 等声明值）时保留，
/// chunked/EOF 分帧的响应不能带 content-length。
pub fn forward_headers(head: &OriginHead, framing: Framing) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (name, value) in &head.headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "connection"
                | "keep-alive"
                | "proxy-connection"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
        ) {
            continue;
        }
        if lower == "content-length" {
            if matches!(framing, Framing::Length(_) | Framing::None) {
                out.push((name.clone(), value.clone()));
            }
            continue;
        }
        out.push((name.clone(), value.clone()));
    }
    out
}

/// 响应体按分帧读完后，该连接是否可回池复用。
pub fn reusable(head: &OriginHead, framing: Framing) -> bool {
    if framing == Framing::Eof {
        // EOF 分帧读完即连接关闭，无从复用。
        return false;
    }
    // HTTP/1.0 响应默认不发 keep-alive（服务器响应完即关闭连接），
    // 除非显式带 Connection: keep-alive，否则不能回池，否则下次复用必撞死连接。
    if head.version < 11
        && !head.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("connection")
                && value.to_ascii_lowercase().contains("keep-alive")
        })
    {
        return false;
    }
    !head.headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("connection") && value.to_ascii_lowercase().contains("close")
    })
}

/// 定长分帧：精确回传 remaining 字节，不足即报错（连接不可复用）。
pub async fn copy_exact<R, W>(reader: &mut R, writer: &mut W, mut remaining: u64) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: futures::AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; STREAM_CHUNK];
    while remaining > 0 {
        let want = buf.len().min(remaining as usize);
        let n = reader
            .read(&mut buf[..want])
            .await
            .context("读取 origin 响应体失败")?;
        if n == 0 {
            bail!("origin 响应体在 Content-Length 结束前被截断");
        }
        writer
            .write_all(&buf[..n])
            .await
            .context("回传 edge 响应体失败")?;
        writer.flush().await.context("回传 edge 响应体失败")?;
        remaining -= n as u64;
    }
    Ok(())
}

/// EOF 分帧：读到 origin 关闭连接为止。
pub async fn copy_until_eof<R, W>(reader: &mut R, writer: &mut W) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: futures::AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; STREAM_CHUNK];
    loop {
        let n = reader
            .read(&mut buf)
            .await
            .context("读取 origin 响应体失败")?;
        if n == 0 {
            return Ok(());
        }
        writer
            .write_all(&buf[..n])
            .await
            .context("回传 edge 响应体失败")?;
        writer.flush().await.context("回传 edge 响应体失败")?;
    }
}

/// chunked 分帧：边解码分帧边回传，edge 收到的是纯数据。
pub async fn copy_chunked<R, W>(reader: &mut R, writer: &mut W) -> Result<()>
where
    R: tokio::io::AsyncBufRead + Unpin,
    W: futures::AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; STREAM_CHUNK];
    loop {
        let mut line = Vec::new();
        let n = reader
            .read_until(b'\n', &mut line)
            .await
            .context("读取 chunk 大小行失败")?;
        if n == 0 {
            bail!("origin 在 chunked 响应结束前关闭了连接");
        }
        let size = parse_chunk_size(&line)?;
        if size == 0 {
            // 终止块：消费 trailer 直到空行。
            loop {
                let mut trailer = Vec::new();
                let tn = reader.read_until(b'\n', &mut trailer).await?;
                if tn == 0 || trailer == b"\r\n" || trailer == b"\n" {
                    break;
                }
            }
            return Ok(());
        }
        let mut remaining = size;
        while remaining > 0 {
            let want = buf.len().min(remaining);
            let n = reader
                .read(&mut buf[..want])
                .await
                .context("读取 chunk 数据失败")?;
            if n == 0 {
                bail!("origin 在 chunk 数据中间关闭了连接");
            }
            writer
                .write_all(&buf[..n])
                .await
                .context("回传 edge 响应体失败")?;
            writer.flush().await.context("回传 edge 响应体失败")?;
            remaining -= n;
        }
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .await
            .context("读取 chunk 结束符失败")?;
    }
}

fn parse_chunk_size(line: &[u8]) -> Result<usize> {
    let text = String::from_utf8_lossy(line);
    let hex = text.split(';').next().unwrap_or("").trim();
    usize::from_str_radix(hex, 16).with_context(|| format!("非法 chunk 大小: {hex:?}"))
}
