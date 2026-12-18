use crate::config::{ConfigStore, OriginSettings, OriginTls, Service};
use crate::metrics;
use crate::origin::{self, OriginConn, OriginHead, OriginPool, PoolKey};
use crate::quic_metadata_protocol_capnp as quic_schema;
use crate::stream::QuinnDuplex;
use anyhow::{bail, Context, Result};
use capnp::message::ReaderOptions;
// futures 的 I/O ext 仅用于泛型透传函数（pump_flush/bridge/write_error 内部），
// 具体类型（quinn / tokio Buf* / boxed 流）统一走 tokio ext，避免方法歧义。
use futures::io::{AsyncReadExt as FuturesReadExt, AsyncWriteExt as FuturesWriteExt};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as TokioReadExt, AsyncWriteExt as TokioWriteExt};
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};
use std::sync::Arc;
use tokio::net::TcpStream;
use tracing::{debug, warn};

/// 官方 tunnelrpc/quic/protocol.go 里的流签名与版本。
pub(crate) const DATA_SIGNATURE: [u8; 6] = [0x0A, 0x36, 0xCD, 0x12, 0xA1, 0x3E];
/// edge 反向调用 cloudflared 的 RPC 流（远程配置下发），由 quic.rs 按签名分派给 rpc.rs。
pub(crate) const RPC_SIGNATURE: [u8; 6] = [0x52, 0xBB, 0x82, 0x5C, 0xDB, 0x65];
const PROTOCOL_VERSION: &[u8] = b"01";

/// websocket 升级需要传给 origin 的 RFC6455 GUID（用于校验响应，实际 Accept 由 origin 计算）。
/// 这里仅保留常量以备日志/调试，签名校验交给本地 origin 服务自身。
const _WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

// quinn 流同时实现 tokio 与 futures 两套 IO trait；统一用 tokio 缓冲层，
// capnp 序列化等需要 futures trait 的位置经 tokio_util::compat 桥接。
type EdgeReader = tokio::io::BufReader<quinn::RecvStream>;
type EdgeWriter = tokio::io::BufWriter<quinn::SendStream>;

/// metadata 条目（保持 edge 下发顺序，同名头不合并）。
pub(crate) type Meta = (String, String);

/// 精确按键取 metadata（HttpMethod / HttpHost 等）。
fn meta_get<'a>(metadata: &'a [Meta], key: &str) -> Option<&'a str> {
    metadata.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

/// 按 HttpHeader:<name> 取请求头（头名大小写不敏感，保留首个）。
fn meta_header<'a>(metadata: &'a [Meta], name: &str) -> Option<&'a str> {
    metadata
        .iter()
        .find(|(k, _)| k.strip_prefix("HttpHeader:").is_some_and(|n| n.eq_ignore_ascii_case(name)))
        .map(|(_, v)| v.as_str())
}

/// 过滤 CR/LF，防请求头拆分注入（官方 edge 会清洗，这里自兜底）。
fn sanitize_header(s: &str) -> String {
    s.chars().filter(|c| *c != '\r' && *c != '\n').collect()
}

/// 回源端点：明文/HTTPS 的 TCP 或本地 unix socket。
#[derive(Debug)]
pub(crate) enum OriginEndpoint {
    Tcp { host: String, port: u16 },
    Unix { path: String },
}

impl OriginEndpoint {
    pub(crate) async fn connect(&self, tls: Option<&OriginTls>, settings: &OriginSettings) -> Result<OriginConn> {
        match self {
            Self::Tcp { host, port } => OriginConn::connect(host, *port, tls, settings).await,
            Self::Unix { path } => OriginConn::connect_unix(path, tls, settings).await,
        }
    }

    /// 连接池 key（unix socket 与 TCP 不可能撞 key）。
    pub(crate) fn pool_key(&self, tls: Option<&OriginTls>) -> PoolKey {
        match self {
            Self::Tcp { host, port } => PoolKey::new(host, *port, tls),
            Self::Unix { path } => PoolKey::new(&format!("unix:{path}"), 0, tls),
        }
    }
}

struct RequestInfo {
    method: String,
    host: String,
    path: String,
    endpoint: OriginEndpoint,
    tls: Option<OriginTls>,
    metadata: Vec<Meta>,
    settings: OriginSettings,
}

/// 匹配到的源站：HTTP(S)/unix 走连接池与 HTTP 代理；TCP（ssh/rdp/…）走 WS 帧隧道。
enum OriginTarget {
    Http {
        endpoint: OriginEndpoint,
        host: String,
        tls: Option<OriginTls>,
    },
    Tcp {
        host: String,
        port: u16,
    },
}

/// edge→本进程 的请求体分帧（官方 buildHTTPRequest 语义，connection/quic_connection.go）：
/// Content-Length → 精确 N 字节裸流；Transfer-Encoding: chunked → 裸流读到 EOF；
/// 两者皆无 → 无请求体。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReqBody {
    None,
    Length(u64),
    Chunked,
}

fn req_body_framing(metadata: &[Meta]) -> ReqBody {
    if let Some(cl) = meta_header(metadata, "Content-Length").and_then(|v| v.trim().parse::<u64>().ok()) {
        return ReqBody::Length(cl);
    }
    if meta_header(metadata, "Transfer-Encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false)
    {
        return ReqBody::Chunked;
    }
    ReqBody::None
}

fn split_url(dest: &str) -> (String, String) {
    let rest = match dest.find("://") {
        Some(i) => &dest[i + 3..],
        None => dest,
    };
    match rest.find('/') {
        Some(i) => (rest[..i].to_string(), rest[i..].to_string()),
        None => (rest.to_string(), "/".to_string()),
    }
}

/// 调用前 quic.rs 已读掉 6 字节数据流签名，这里从 2 字节版本号开始。
pub async fn serve_data_stream(stream: QuinnDuplex, config: Arc<ConfigStore>) -> Result<()> {
    metrics::stream_enter();
    let result = serve_data_stream_inner(stream, config).await;
    metrics::stream_exit();
    result
}

async fn serve_data_stream_inner(stream: QuinnDuplex, config: Arc<ConfigStore>) -> Result<()> {
    let mut reader = EdgeReader::new(stream.recv);
    let mut writer = EdgeWriter::new(stream.send);

    read_and_dispatch(&mut reader, &mut writer, &config).await
}

/// 读取一条数据流，完成签名/ConnectRequest 解析后按 HTTP 或 WebSocket 分派。
async fn read_and_dispatch(
    reader: &mut EdgeReader,
    writer: &mut EdgeWriter,
    config: &ConfigStore,
) -> Result<()> {
    let mut version = [0u8; 2];
    reader.read_exact(&mut version).await.context("读取流版本失败")?;
    if &version[..] != PROTOCOL_VERSION {
        bail!("不支持的数据流协议版本");
    }

    let message = capnp_futures::serialize::read_message(&mut reader.compat(), ReaderOptions::new())
        .await
        .context("读取 ConnectRequest 失败")?;
    let request = message.get_root::<quic_schema::connect_request::Reader>()?;
    let dest = request.get_dest()?.to_string()?;
    // 头列表保序收集，不合并同名头（官方 metadata 即 List(Metadata)）。
    let metadata: Vec<Meta> = request
        .get_metadata()?
        .iter()
        .map(|entry| Ok((entry.get_key()?.to_string()?, entry.get_val()?.to_string()?)))
        .collect::<Result<Vec<_>>>()?;
    let connection_type = request.get_type()?;

    if connection_type != quic_schema::ConnectionType::Http
        && connection_type != quic_schema::ConnectionType::Websocket
    {
        warn!(?connection_type, "暂不支持非 HTTP 请求，返回 502");
        write_error(writer, 502, "unsupported connection type").await?;
        return Ok(());
    }
    // drop message 借用后进入下游；metadata 已拷贝为拥有类型。
    drop(message);

    let method = meta_get(&metadata, "HttpMethod").unwrap_or("GET").to_string();
    let (url_host, path_and_query) = split_url(&dest);
    let host = meta_get(&metadata, "HttpHost")
        .map(|h| h.to_string())
        .unwrap_or_else(|| url_host.clone());
    let target = config.resolve(&host, &path_and_query);
    let origin = match target.service {
        Service::Http { host: origin_host, port, tls } => OriginTarget::Http {
            endpoint: OriginEndpoint::Tcp { host: origin_host, port },
            host: target.host_header.unwrap_or(host),
            tls,
        },
        Service::Unix { path } => OriginTarget::Http {
            endpoint: OriginEndpoint::Unix { path },
            host: target.host_header.unwrap_or(host),
            tls: None,
        },
        Service::Tcp { host, port } => OriginTarget::Tcp { host, port },
        Service::Status(code) => {
            debug!(%host, %path_and_query, code, "命中 http_status 规则");
            write_connect_response(writer, code, &[]).await?;
            writer.flush().await?;
            return Ok(());
        }
        Service::Unsupported(service) => {
            warn!(%service, %host, "命中不受支持的 ingress service，返回 502");
            write_error(writer, 502, "unsupported ingress service").await?;
            return Ok(());
        }
    };

    // tcp/ssh/rdp/smb：edge 必须用 WebSocket 连接接入，直接隧道到本地 TCP。
    if let OriginTarget::Tcp { host, port } = &origin {
        if connection_type != quic_schema::ConnectionType::Websocket {
            warn!(%host, port, "TCP service 收到非 WebSocket 请求，返回 502");
            write_error(writer, 502, "tcp service requires websocket").await?;
            return Ok(());
        }
        return serve_tcp_tunnel(reader, writer, host, *port, &metadata, &target.settings).await;
    }
    let OriginTarget::Http { endpoint, host, tls } = origin else {
        unreachable!()
    };
    debug!(%host, %path_and_query, ?endpoint, ?connection_type, "转发到 origin");

    let info = RequestInfo {
        method,
        host,
        path: path_and_query,
        endpoint,
        tls,
        metadata,
        settings: target.settings,
    };

    match connection_type {
        quic_schema::ConnectionType::Websocket => serve_websocket(reader, writer, info).await,
        _ => serve_http(reader, writer, info).await,
    }
}

/// 普通 HTTP：请求体流式转发（不整段缓存），响应头解析后，响应体按分帧
/// （Content-Length / chunked / EOF）逐块流式回传 edge，内存占用不随文件大小增长。
/// 支持 Expect: 100-continue 与 Transfer-Encoding: chunked 的上传请求。
async fn serve_http(reader: &mut EdgeReader, writer: &mut EdgeWriter, info: RequestInfo) -> Result<()> {
    // http2Origin（官方 ForceAttemptHTTP2）：仅 HTTPS 回源走 h2，明文回源仍是 HTTP/1.1。
    if info.settings.http2_origin && info.tls.is_some() {
        return serve_http_h2_origin(reader, writer, info).await;
    }
    let body = req_body_framing(&info.metadata);
    let expect_continue = meta_header(&info.metadata, "Expect")
        .map(|v| v.eq_ignore_ascii_case("100-continue"))
        .unwrap_or(false);

    // disableChunkedEncoding 且请求体无定长声明：先缓冲全部请求体再按 Content-Length 发送
    // （官方 disableChunkedEncoding 语义；缓冲受 1GB 上限保护）。
    let buffered = if info.settings.disable_chunked_encoding && matches!(body, ReqBody::Chunked) {
        match buffer_edge_body(&mut *reader).await {
            Ok(b) => Some(b),
            Err(e) => {
                debug!(error = format!("{e:#}"), "缓冲请求体失败，返回 502");
                write_error(writer, 502, &format!("origin 请求失败: {e:#}")).await?;
                return Ok(());
            }
        }
    } else {
        None
    };

    let head = build_request_head(&info, &body, buffered.as_ref().map(|b| b.len()));

    // 连接/发送请求头失败统一回 502：访客拿到明确的网关错误，
    // 而不是 edge 的断流错误页。
    let mut conn = match request_origin(&info, &head).await {
        Ok(c) => c,
        Err(e) => {
            debug!(error = format!("{e:#}"), "origin 请求失败，返回 502");
            write_error(writer, 502, &format!("origin 请求失败: {e:#}")).await?;
            return Ok(());
        }
    };

    // Expect: 100-continue（官方由 Go transport 处理）：先探一次响应头，
    // origin 直接给出最终响应就跳过请求体；100 Continue 则继续发送。
    if !matches!(body, ReqBody::None) && expect_continue {
        match origin::read_head(&mut conn).await {
            Ok(h) if h.status >= 200 => return respond(writer, &info, conn, h).await,
            Ok(_) => {} // 1xx：继续发送请求体
            Err(e) => {
                debug!(error = format!("{e:#}"), "等待 origin 响应（100 Continue）失败，返回 502");
                write_error(writer, 502, &format!("origin 请求失败: {e:#}")).await?;
                return Ok(());
            }
        }
    }

    let sent = if let Some(b) = &buffered {
        conn.writer.write_all(b).await.context("发送请求体到 origin 失败")
    } else {
        match body {
            ReqBody::None => Ok(()),
            ReqBody::Length(n) => forward_body_exact(&mut *reader, &mut conn.writer, n).await,
            ReqBody::Chunked => forward_body_chunked(&mut *reader, &mut conn.writer).await,
        }
    };
    if let Err(e) = sent {
        // 响应头尚未发出，仍可回 502。
        debug!(error = format!("{e:#}"), "转发请求体失败，返回 502");
        write_error(writer, 502, &format!("origin 请求失败: {e:#}")).await?;
        return Ok(());
    }

    // 读响应头失败时：无请求体的请求（GET/HEAD 等）整个请求已发完，
    // "origin 关闭连接于响应头之前" 多为复用了已被 origin 关闭的空闲连接，
    // 用全新连接重试一次是安全的；有请求体的请求无法安全重放，直接 502。
    let head = match origin::read_head(&mut conn).await {
        Ok(h) => h,
        Err(e) if matches!(body, ReqBody::None) && e.to_string().contains("关闭了连接") => {
            debug!(error = format!("{e:#}"), "origin 空闲连接已被对端关闭，用新连接重试");
            drop(conn);
            let mut fresh = match info.endpoint.connect(info.tls.as_ref(), &info.settings).await {
                Ok(c) => c,
                Err(e2) => {
                    debug!(error = format!("{e2:#}"), "origin 请求失败，返回 502");
                    write_error(writer, 502, &format!("origin 请求失败: {e2:#}")).await?;
                    return Ok(());
                }
            };
            if let Err(e2) = send_head(&mut fresh, &head).await {
                debug!(error = format!("{e2:#}"), "origin 请求失败，返回 502");
                write_error(writer, 502, &format!("origin 请求失败: {e2:#}")).await?;
                return Ok(());
            }
            match origin::read_head(&mut fresh).await {
                Ok(h) => {
                    conn = fresh;
                    h
                }
                Err(e2) => {
                    debug!(error = format!("{e2:#}"), "origin 请求失败，返回 502");
                    write_error(writer, 502, &format!("origin 请求失败: {e2:#}")).await?;
                    return Ok(());
                }
            }
        }
        Err(e) => {
            debug!(error = format!("{e:#}"), "origin 请求失败，返回 502");
            write_error(writer, 502, &format!("origin 请求失败: {e:#}")).await?;
            return Ok(());
        }
    };
    respond(writer, &info, conn, head).await
}

/// http2Origin 路径（QUIC edge）：请求头/体经 h2 发往 origin（单连接多路复用），
/// 响应体以流结束为界统一透传。请求体分帧语义与 HTTP/1.1 路径一致：
/// Content-Length 精确转发；chunked 透传原始字节到 EOF（h2 无 chunked 概念）；
/// disableChunkedEncoding 时先缓冲再按定长发送。
async fn serve_http_h2_origin(
    reader: &mut EdgeReader,
    writer: &mut EdgeWriter,
    info: RequestInfo,
) -> Result<()> {
    let body = req_body_framing(&info.metadata);
    let buffered = if info.settings.disable_chunked_encoding && matches!(body, ReqBody::Chunked) {
        match buffer_edge_body(&mut *reader).await {
            Ok(b) => Some(b),
            Err(e) => {
                debug!(error = format!("{e:#}"), "缓冲请求体失败，返回 502");
                write_error(writer, 502, &format!("origin 请求失败: {e:#}")).await?;
                return Ok(());
            }
        }
    } else {
        None
    };

    let content_length = match &buffered {
        Some(b) => Some(b.len() as u64),
        None => match body {
            ReqBody::None => Some(0),
            ReqBody::Length(n) => Some(n),
            ReqBody::Chunked => None,
        },
    };

    let (mut body_w, resp_fut) = match crate::origin_h2::send_request(
        &info.endpoint,
        info.tls.as_ref(),
        &info.settings,
        &info.method,
        &info.path,
        &info.host,
        &info.metadata,
        content_length,
    )
    .await
    {
        Ok(x) => x,
        Err(e) => {
            debug!(error = format!("{e:#}"), "origin h2 请求失败，返回 502");
            write_error(writer, 502, &format!("origin 请求失败: {e:#}")).await?;
            return Ok(());
        }
    };

    let sent = if let Some(b) = &buffered {
        TokioWriteExt::write_all(&mut body_w, b)
            .await
            .context("发送请求体到 origin 失败")
            .map(|_| ())
    } else {
        match body {
            ReqBody::None => Ok(()),
            ReqBody::Length(n) => forward_body_exact(&mut *reader, &mut body_w, n).await,
            ReqBody::Chunked => crate::origin_h2::forward_body_until_eof(&mut *reader, &mut body_w).await,
        }
    };
    if let Err(e) = sent {
        debug!(error = format!("{e:#}"), "转发请求体失败，返回 502");
        write_error(writer, 502, &format!("origin 请求失败: {e:#}")).await?;
        return Ok(());
    }
    if let Err(e) = TokioWriteExt::shutdown(&mut body_w).await {
        debug!(error = format!("{e:#}"), "结束 origin h2 请求体失败，返回 502");
        write_error(writer, 502, &format!("origin 请求失败: {e:#}")).await?;
        return Ok(());
    }

    let (head, mut resp_body) = match crate::origin_h2::wait_response(resp_fut).await {
        Ok(x) => x,
        Err(e) => {
            debug!(error = format!("{e:#}"), "origin h2 响应失败，返回 502");
            write_error(writer, 502, &format!("origin 请求失败: {e:#}")).await?;
            return Ok(());
        }
    };

    // 分帧判定只用于响应头过滤（h2 响应若带 content-length 则保留原值）；
    // body 一律读到流结束（h2 的 EOS 是权威边界）。
    let framing = origin::classify(&head, &info.method);
    let headers = origin::forward_headers(&head, framing);
    write_connect_response(writer, head.status, &headers).await?;
    writer.flush().await?;

    let mut sink = writer.compat_write();
    origin::copy_until_eof(&mut resp_body, &mut sink).await
}

/// 响应回传的公共尾部：分类分帧 → 写 ConnectResponse → 流式转发响应体 → 连接回池。
async fn respond(
    writer: &mut EdgeWriter,
    info: &RequestInfo,
    mut conn: OriginConn,
    head: OriginHead,
) -> Result<()> {
    let framing = origin::classify(&head, &info.method);
    let headers = origin::forward_headers(&head, framing);
    write_connect_response(writer, head.status, &headers).await?;
    writer.flush().await?;

    let streamed = match framing {
        origin::Framing::None => Ok(()),
        origin::Framing::Length(n) => origin::copy_exact(&mut conn.reader, &mut writer.compat_write(), n).await,
        origin::Framing::Chunked => origin::copy_chunked(&mut conn.reader, &mut writer.compat_write()).await,
        origin::Framing::Eof => origin::copy_until_eof(&mut conn.reader, &mut writer.compat_write()).await,
    };
    match streamed {
        Ok(()) => {
            if origin::reusable(&head, framing) {
                OriginPool::global().checkin(
                    &info.endpoint.pool_key(info.tls.as_ref()),
                    conn,
                    info.settings.keep_alive_timeout,
                );
            }
            Ok(())
        }
        Err(e) => {
            // 中途失败（origin 断开或访客中断）：连接作废不回池，错误上抛由调用方记录。
            Err(e)
        }
    }
}

/// 取一条可用 origin 连接并只发送请求头（请求体随后流式转发）：
/// 优先复用池内 keep-alive 连接，失效则重建一次；
/// 新建连接失败意味着 origin 不可达，直接上抛（调用方回 502）。
async fn request_origin(info: &RequestInfo, head: &[u8]) -> Result<OriginConn> {
    let key = info.endpoint.pool_key(info.tls.as_ref());
    if let Some(mut conn) = OriginPool::global().checkout(&key) {
        match send_head(&mut conn, head).await {
            Ok(()) => return Ok(conn),
            Err(e) => debug!(error = format!("{e:#}"), "复用的 origin 连接已失效，重建连接"),
        }
    }
    let mut conn = info.endpoint.connect(info.tls.as_ref(), &info.settings).await?;
    send_head(&mut conn, head).await?;
    Ok(conn)
}

async fn send_head(conn: &mut OriginConn, head: &[u8]) -> Result<()> {
    conn.writer.write_all(head).await.context("发送请求头到 origin 失败")
}

/// 拼 HTTP/1.1 请求头。不发 `Connection: close`，HTTP/1.1 默认 keep-alive，
/// 响应读完后连接可回池复用。请求体分帧由调用方按 ReqBody 声明。
fn build_request_head(info: &RequestInfo, body: &ReqBody, buffered_len: Option<usize>) -> Vec<u8> {
    let mut headers = String::new();
    headers.push_str(&format!("{} {} HTTP/1.1\r\n", info.method, info.path));
    headers.push_str(&format!("Host: {}\r\n", info.host));
    let mut present = Vec::new();
    append_request_headers(&mut headers, &info.metadata, true, &mut present);
    match (buffered_len, body) {
        (Some(n), _) => headers.push_str(&format!("Content-Length: {n}\r\n")),
        (_, ReqBody::Length(n)) => headers.push_str(&format!("Content-Length: {n}\r\n")),
        (_, ReqBody::Chunked) => headers.push_str("Transfer-Encoding: chunked\r\n"),
        (_, ReqBody::None) => headers.push_str("Content-Length: 0\r\n"),
    }
    headers.push_str("\r\n");
    headers.into_bytes()
}

/// 精确转发 n 字节请求体（edge → origin），全程不整段缓存。
pub(crate) async fn forward_body_exact<R, W>(reader: &mut R, writer: &mut W, mut remaining: u64) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 64 * 1024];
    while remaining > 0 {
        let want = buf.len().min(remaining as usize);
        let n = reader
            .read(&mut buf[..want])
            .await
            .context("读取 edge 请求体失败")?;
        if n == 0 {
            bail!("edge 请求体在 Content-Length 结束前被截断");
        }
        writer
            .write_all(&buf[..n])
            .await
            .context("发送请求体到 origin 失败")?;
        remaining -= n as u64;
    }
    Ok(())
}

/// chunked 请求体：edge 侧裸流读到 EOF（官方语义），向 origin 按 chunked 重新分块发送。
pub(crate) async fn forward_body_chunked<R, W>(reader: &mut R, writer: &mut W) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf).await.context("读取 edge 请求体失败")?;
        if n == 0 {
            break;
        }
        writer
            .write_all(format!("{n:x}\r\n").as_bytes())
            .await
            .context("发送请求体到 origin 失败")?;
        writer
            .write_all(&buf[..n])
            .await
            .context("发送请求体到 origin 失败")?;
        writer.write_all(b"\r\n").await.context("发送请求体到 origin 失败")?;
    }
    writer
        .write_all(b"0\r\n\r\n")
        .await
        .context("发送请求体到 origin 失败")?;
    Ok(())
}

/// disableChunkedEncoding：缓冲整个请求体（上限 1GB）后按 Content-Length 发送。
async fn buffer_edge_body<R: tokio::io::AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    const MAX_BUFFERED: usize = 1024 * 1024 * 1024;
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf).await.context("读取 edge 请求体失败")?;
        if n == 0 {
            break;
        }
        if out.len() + n > MAX_BUFFERED {
            bail!("请求体超过 disableChunkedEncoding 缓冲上限 (1GB)");
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// WebSocket：发 Upgrade 请求 → 读 origin 的 101 响应头 → 回写 ConnectResponse → 双向裸字节透传。
async fn serve_websocket(
    reader: &mut EdgeReader,
    writer: &mut EdgeWriter,
    info: RequestInfo,
) -> Result<()> {
    // websocket 是长连接 hijack，不走连接池（与官方一致，每次单独拨号）。
    let mut upstream = match info
        .endpoint
        .connect(info.tls.as_ref(), &info.settings)
        .await
    {
        Ok(s) => s,
        Err(e) => {
            debug!(endpoint = ?info.endpoint, error = %e, "连接 origin 失败，返回 502");
            write_error(writer, 502, &format!("origin 请求失败: {e}")).await?;
            return Ok(());
        }
    };

    // 官方 proxyHTTPRequest：websocket 请求无 body，并补齐缺失的升级头。
    // edge 通常已透传 Sec-WebSocket-Key/Version/Upgrade/Connection，重复追加会导致
    // origin 拒绝（如 Sec-WebSocket-Version multiple values），因此按头名去重。
    let mut headers = String::new();
    headers.push_str(&format!("{} {} HTTP/1.1\r\n", info.method, info.path));
    headers.push_str(&format!("Host: {}\r\n", info.host));
    let mut present: Vec<String> = Vec::new();
    append_request_headers(&mut headers, &info.metadata, false, &mut present);
    let has = |name: &str| present.iter().any(|p| p.eq_ignore_ascii_case(name));
    if !has("connection") {
        headers.push_str("Connection: Upgrade\r\n");
    }
    if !has("upgrade") {
        headers.push_str("Upgrade: websocket\r\n");
    }
    if !has("sec-websocket-version") {
        headers.push_str("Sec-WebSocket-Version: 13\r\n");
    }
    headers.push_str("\r\n");
    debug!(host = %info.host, "发送 WebSocket Upgrade 请求到 origin");
    upstream.writer.write_all(headers.as_bytes()).await?;

    // 只读响应头到 \r\n\r\n，绝不 read_to_end（101 后连接保持打开）。
    let head = read_response_head(&mut upstream.reader).await?;
    let (status, response_headers, _) = parse_http_response(&head)?;
    if status != 101 {
        debug!(status, "origin 未返回 101，WebSocket 升级失败");
        write_connect_response(writer, status, &response_headers).await?;
        writer.flush().await?;
        return Ok(());
    }

    debug!("WebSocket 升级成功，进入双向透传");
    write_connect_response(writer, status, &response_headers).await?;
    writer.flush().await?;

    // 握手完成：两侧统一经 compat 转成 futures 流做双向透传（BufReader 预读字节不会丢）。
    let mut up_read = upstream.reader.compat();
    let mut up_write = upstream.writer.compat_write();

    bridge(&mut reader.compat(), &mut writer.compat_write(), &mut up_read, &mut up_write).await
}

/// 单向搬运：写满一块缓冲才 flush（EOF 后关闭写端以传递半关闭）。
/// 小包（不足缓冲区）立即 flush 以保协议交互延迟；大流量下攒满缓冲再刷，
/// 显著减少系统调用。
pub(crate) async fn pump_flush<R, W>(r: &mut R, w: &mut W) -> std::io::Result<u64>
where
    R: futures::AsyncRead + Unpin,
    W: futures::AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 16 * 1024];
    let mut total = 0u64;
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        w.write_all(&buf[..n]).await?;
        if n < buf.len() {
            // 读到不满一块：对端暂时没有更多数据，立即冲刷保证低延迟。
            w.flush().await?;
        }
        total += n as u64;
    }
    w.flush().await?;
    let _ = w.close().await;
    Ok(total)
}

/// 双向透传：任一方向结束后，给另一方向 5s 收尾时间（而不是直接丢弃，避免截断缓冲数据）。
pub(crate) async fn bridge<ER, EW, UR, UW>(
    edge_r: &mut ER,
    edge_w: &mut EW,
    up_r: &mut UR,
    up_w: &mut UW,
) -> Result<()>
where
    ER: futures::AsyncRead + Unpin,
    EW: futures::AsyncWrite + Unpin,
    UR: futures::AsyncRead + Unpin,
    UW: futures::AsyncWrite + Unpin,
{
    let to_origin = pump_flush(edge_r, up_w);
    let to_edge = pump_flush(up_r, edge_w);
    tokio::pin!(to_origin);
    tokio::pin!(to_edge);
    let grace = std::time::Duration::from_secs(5);
    tokio::select! {
        r = &mut to_origin => {
            r.context("客户端→origin 透传失败")?;
            if let Ok(r) = tokio::time::timeout(grace, &mut to_edge).await {
                r.context("origin→客户端 透传失败")?;
            }
        }
        r = &mut to_edge => {
            r.context("origin→客户端 透传失败")?;
            if let Ok(r) = tokio::time::timeout(grace, &mut to_origin).await {
                r.context("客户端→origin 透传失败")?;
            }
        }
    }
    Ok(())
}

/// tcp/ssh/rdp/smb service：edge 的 WebSocket 请求在 cloudflared 侧终止 WS 帧，
/// 底层字节直接转发到本地 TCP（对齐官方 tcpOverWSConnection.Stream）。
async fn serve_tcp_tunnel(
    reader: &mut EdgeReader,
    writer: &mut EdgeWriter,
    host: &str,
    port: u16,
    metadata: &[Meta],
    settings: &crate::config::OriginSettings,
) -> Result<()> {
    let upstream = match tokio::time::timeout(settings.connect_timeout, TcpStream::connect((host, port))).await {
        Ok(Ok(s)) => {
            let _ = s.set_nodelay(true);
            s
        }
        Ok(Err(e)) => {
            debug!(origin = %host, port, error = %e, "连接 TCP origin 失败，返回 502");
            write_error(writer, 502, &format!("origin 请求失败: {e}")).await?;
            return Ok(());
        }
        Err(_) => {
            debug!(origin = %host, port, "连接 TCP origin 超时，返回 502");
            write_error(writer, 502, "origin connect timeout").await?;
            return Ok(());
        }
    };
    let key = meta_header(metadata, "Sec-WebSocket-Key");
    let Some(key) = key else {
        write_error(writer, 502, "tcp service 缺少 Sec-WebSocket-Key").await?;
        return Ok(());
    };
    let headers = vec![
        ("Upgrade".to_string(), "websocket".to_string()),
        ("Connection".to_string(), "Upgrade".to_string()),
        ("Sec-WebSocket-Accept".to_string(), crate::wsframe::accept_key(key)),
    ];
    write_connect_response(writer, 101, &headers).await?;
    writer.flush().await?;
    debug!(%host, port, "TCP service 握手完成，进入 WS 帧隧道");
    crate::wsframe::pump(reader.compat(), writer.compat_write(), upstream).await
}

/// 把 metadata 里的 HttpHeader:* 追加到请求头（保持下发顺序，同名头各占一行）。
/// http_mode=true 时过滤掉 hop-by-hop / 分帧控制头；websocket 模式保留原始头
/// （含 Sec-WebSocket-Key）。头名与值均过滤 CR/LF，防请求拆分注入。
fn append_request_headers(out: &mut String, metadata: &[Meta], http_mode: bool, present: &mut Vec<String>) {
    for (key, value) in metadata {
        if let Some(name) = key.strip_prefix("HttpHeader:") {
            let lower = name.to_ascii_lowercase();
            let skip = lower == "host"
                || lower == "content-length"
                || (http_mode
                    && (lower == "connection"
                        || lower == "upgrade"
                        || lower == "transfer-encoding"
                        || lower == "sec-websocket-key"
                        || lower == "sec-websocket-version"));
            if !skip {
                let name = sanitize_header(name);
                let value = sanitize_header(value);
                present.push(name.clone());
                out.push_str(&format!("{}: {}\r\n", name, value));
            }
        }
    }
}

/// 从字节流中解析 HTTP 响应：状态行 / 响应头列表 / body。
/// 解析结果：状态码、响应头列表、头部之后的剩余字节。
pub(crate) type ParsedResponse<'a> = (u16, Vec<(String, String)>, &'a [u8]);

pub(crate) fn parse_http_response(response: &[u8]) -> Result<ParsedResponse<'_>> {
    let split = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("本地服务返回了非法 HTTP 响应（缺少头部结束符）")?;
    let head = &response[..split + 4];
    let body = &response[split + 4..];

    let status_line = String::from_utf8_lossy(head)
        .lines()
        .next()
        .unwrap_or("HTTP/1.1 502 Bad Gateway")
        .to_string();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(502);

    let mut headers = Vec::new();
    for line in String::from_utf8_lossy(head).lines().skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            // HTTP 模式跳过 hop-by-hop；websocket 模式下这些头正是握手所需，全部保留。
            if status != 101 {
                let lower = name.trim().to_ascii_lowercase();
                if lower == "transfer-encoding" || lower == "connection" {
                    continue;
                }
            }
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    Ok((status, headers, body))
}

/// 逐行读取响应头直到空行（\r\n），返回包含结束符的头部字节。
pub(crate) async fn read_response_head<R>(reader: &mut R) -> Result<Vec<u8>>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    let mut head = Vec::new();
    loop {
        let n = reader.read_until(b'\n', &mut head).await.context("读取 origin 响应头失败")?;
        if n == 0 {
            bail!("origin 在响应头完成前关闭了连接");
        }
        if head.ends_with(b"\r\n\r\n") || head.ends_with(b"\n\n") {
            break;
        }
        if head.len() > 64 * 1024 {
            bail!("origin 响应头过大");
        }
    }
    Ok(head)
}

/// 写 ConnectResponse（6字节签名 + 版本 + capnp metadata）。
async fn write_connect_response(
    writer: &mut EdgeWriter,
    status: u16,
    headers: &[(String, String)],
) -> Result<()> {
    writer.write_all(&DATA_SIGNATURE).await?;
    writer.write_all(PROTOCOL_VERSION).await?;
    let mut message = capnp::message::Builder::new_default();
    {
        let mut root = message.init_root::<quic_schema::connect_response::Builder>();
        root.set_error("");
        let mut list = root.init_metadata((headers.len() + 1) as u32);
        let status_text = status.to_string();
        let mut status_meta = list.reborrow().get(0);
        status_meta.set_key("HttpStatus");
        status_meta.set_val(status_text.as_str());
        for (i, (name, value)) in headers.iter().enumerate() {
            let mut meta = list.reborrow().get(i as u32 + 1);
            meta.set_key(format!("HttpHeader:{}", name));
            meta.set_val(value);
        }
    }
    capnp_futures::serialize::write_message(&mut writer.compat_write(), message).await?;
    Ok(())
}

async fn write_error<W>(writer: &mut W, status: u16, message: &str) -> Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    if status >= 500 {
        crate::metrics::track_error();
    }
    writer.write_all(&DATA_SIGNATURE).await?;
    writer.write_all(PROTOCOL_VERSION).await?;
    let mut capnp_msg = capnp::message::Builder::new_default();
    {
        let mut root = capnp_msg.init_root::<quic_schema::connect_response::Builder>();
        root.set_error(message);
        let mut list = root.init_metadata(1);
        let mut meta = list.reborrow().get(0);
        let status_text = status.to_string();
        meta.set_key("HttpStatus");
        meta.set_val(status_text.as_str());
    }
    capnp_futures::serialize::write_message(&mut writer.compat_write(), capnp_msg).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod body_tests {
    use super::*;

    /// edge 裸流 → origin 标准 chunked：每块带十六进制长度，以 0 块收尾。
    #[tokio::test]
    async fn chunked_upload_is_reframed() {
        let data = vec![b'x'; 70_000]; // 超过 64KB 缓冲，至少分两块
        let mut reader = &data[..];
        let mut out = Vec::new();
        forward_body_chunked(&mut reader, &mut out).await.unwrap();
        assert!(out.ends_with(b"0\r\n\r\n"));
        // 用 origin::copy_chunked 反解析，应还原原始字节（往返一致）。
        let mut r = tokio::io::BufReader::new(&out[..]);
        let mut decoded: Vec<u8> = Vec::new();
        crate::origin::copy_chunked(&mut r, &mut futures::io::Cursor::new(&mut decoded)).await.unwrap();
        assert_eq!(decoded, data);
    }

    #[tokio::test]
    async fn empty_chunked_upload_is_just_terminator() {
        let mut reader: &[u8] = b"";
        let mut out = Vec::new();
        forward_body_chunked(&mut reader, &mut out).await.unwrap();
        assert_eq!(out, b"0\r\n\r\n");
    }

    #[test]
    fn sanitize_strips_crlf() {
        assert_eq!(sanitize_header("a\r\nX-Evil: 1"), "aX-Evil: 1");
    }
}
