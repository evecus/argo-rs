use crate::config::{ConfigStore, OriginTls, Service};
use crate::origin::{self, OriginConn, OriginHead, OriginPool, PoolKey};
use crate::quic_metadata_protocol_capnp as quic_schema;
use crate::stream::QuinnDuplex;
use anyhow::{bail, Context, Result};
use capnp::message::ReaderOptions;
use futures::io::{AsyncReadExt, AsyncWriteExt, BufReader, BufWriter};
// TcpStream / compat 流实现的是 tokio 的 I/O trait，用 `as _` 引入避免与 futures 同名 trait 冲突。
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};
use std::collections::HashMap;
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

type EdgeReader = BufReader<quinn::RecvStream>;
type EdgeWriter = BufWriter<quinn::SendStream>;

struct RequestInfo {
    method: String,
    host: String,
    path: String,
    origin_host: String,
    port: u16,
    tls: Option<OriginTls>,
    metadata: HashMap<String, String>,
}

/// 匹配到的源站：HTTP(S) 走连接池与 HTTP 代理；TCP（ssh/rdp/…）走 WS 帧隧道。
enum OriginTarget {
    Http {
        origin_host: String,
        port: u16,
        host: String,
        tls: Option<OriginTls>,
    },
    Tcp {
        host: String,
        port: u16,
    },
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
    let mut reader = BufReader::new(stream.recv);
    let mut writer = BufWriter::new(stream.send);

    let is_ws = read_and_dispatch(&mut reader, &mut writer, &config).await;
    if let Err(e) = is_ws {
        // 区分：连接类错误仍需记录；这里统一由调用方记录，保持返回语义。
        return Err(e);
    }
    Ok(())
}

/// 读取一条数据流，完成签名/ConnectRequest 解析后按 HTTP 或 WebSocket 分派。
/// 返回 bool 表示是否为 websocket（供将来统计），错误向外传播。
async fn read_and_dispatch(
    reader: &mut EdgeReader,
    writer: &mut EdgeWriter,
    config: &ConfigStore,
) -> Result<bool> {
    let mut version = [0u8; 2];
    reader.read_exact(&mut version).await.context("读取流版本失败")?;
    if &version[..] != PROTOCOL_VERSION {
        bail!("不支持的数据流协议版本");
    }

    let message = capnp_futures::serialize::read_message(&mut *reader, ReaderOptions::new())
        .await
        .context("读取 ConnectRequest 失败")?;
    let request = message.get_root::<quic_schema::connect_request::Reader>()?;
    let dest = request.get_dest()?.to_string()?;
    let mut metadata = HashMap::new();
    for entry in request.get_metadata()?.iter() {
        metadata.insert(entry.get_key()?.to_string()?, entry.get_val()?.to_string()?);
    }
    let connection_type = request.get_type()?;

    if connection_type != quic_schema::ConnectionType::Http
        && connection_type != quic_schema::ConnectionType::Websocket
    {
        warn!(?connection_type, "暂不支持非 HTTP 请求，返回 502");
        write_error(writer, 502, "unsupported connection type").await?;
        return Ok(false);
    }
    // drop message 借用后进入下游；metadata 已拷贝为拥有类型。
    drop(message);

    let method = metadata
        .get("HttpMethod")
        .cloned()
        .unwrap_or_else(|| "GET".to_string());
    let (url_host, path_and_query) = split_url(&dest);
    let host = metadata
        .get("HttpHost")
        .cloned()
        .unwrap_or_else(|| url_host.clone());
    let target = config.resolve(&host, &path_and_query);
    let origin = match target.service {
        Service::Http { host: origin_host, port, tls } => OriginTarget::Http {
            origin_host,
            port,
            host: target.host_header.unwrap_or(host),
            tls,
        },
        Service::Tcp { host, port } => OriginTarget::Tcp { host, port },
        Service::Status(code) => {
            debug!(%host, %path_and_query, code, "命中 http_status 规则");
            write_connect_response(writer, code, &[]).await?;
            writer.flush().await?;
            return Ok(false);
        }
        Service::Unsupported(service) => {
            warn!(%service, %host, "命中不受支持的 ingress service，返回 502");
            write_error(writer, 502, "unsupported ingress service").await?;
            return Ok(false);
        }
    };

    // tcp/ssh/rdp/smb：edge 必须用 WebSocket 连接接入，直接隧道到本地 TCP。
    if let OriginTarget::Tcp { host, port } = origin {
        if connection_type != quic_schema::ConnectionType::Websocket {
            warn!(%host, port, "TCP service 收到非 WebSocket 请求，返回 502");
            write_error(writer, 502, "tcp service requires websocket").await?;
            return Ok(false);
        }
        serve_tcp_tunnel(reader, writer, &host, port, &metadata).await?;
        return Ok(true);
    }
    let OriginTarget::Http { origin_host, port, host, tls } = origin else {
        unreachable!()
    };
    debug!(%host, %path_and_query, %origin_host, port, ?connection_type, "转发到 origin");

    let info = RequestInfo {
        method,
        host,
        path: path_and_query,
        origin_host,
        port,
        tls,
        metadata,
    };

    match connection_type {
        quic_schema::ConnectionType::Websocket => {
            serve_websocket(reader, writer, info).await?;
            Ok(true)
        }
        _ => {
            serve_http(reader, writer, info).await?;
            Ok(false)
        }
    }
}

/// 普通 HTTP：读请求体 → 经连接池发 origin → 响应头解析后，响应体按分帧
/// （Content-Length / chunked / EOF）逐块流式回传 edge，内存占用不随文件大小增长。
async fn serve_http(reader: &mut EdgeReader, writer: &mut EdgeWriter, info: RequestInfo) -> Result<()> {
    let content_length = info
        .metadata
        .get("HttpHeader:Content-Length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).await.context("读取请求体失败")?;
    }

    // 连接/发送/读响应头失败统一回 502：访客拿到明确的网关错误，
    // 而不是 edge 的断流错误页。
    let (mut conn, head) = match request_origin(&info, &body).await {
        Ok(ok) => ok,
        Err(e) => {
            warn!(error = format!("{e:#}"), "origin 请求失败，返回 502");
            write_error(writer, 502, &format!("origin 请求失败: {e:#}")).await?;
            return Ok(());
        }
    };

    let framing = origin::classify(&head, &info.method);
    let headers = origin::forward_headers(&head, framing);
    write_connect_response(writer, head.status, &headers).await?;
    writer.flush().await?;

    let streamed = match framing {
        origin::Framing::None => Ok(()),
        origin::Framing::Length(n) => origin::copy_exact(&mut conn.reader, writer, n).await,
        origin::Framing::Chunked => origin::copy_chunked(&mut conn.reader, writer).await,
        origin::Framing::Eof => origin::copy_until_eof(&mut conn.reader, writer).await,
    };
    match streamed {
        Ok(()) => {
            if origin::reusable(&head, framing) {
                OriginPool::global().checkin(
                    &PoolKey::new(&info.origin_host, info.port, info.tls.as_ref()),
                    conn,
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

/// 取一条可用 origin 连接并发请求、读响应头：优先复用池内 keep-alive 连接，
/// 失效则重建一次；新建连接失败意味着 origin 不可达，直接上抛（调用方回 502）。
async fn request_origin(info: &RequestInfo, body: &[u8]) -> Result<(OriginConn, OriginHead)> {
    let head_bytes = build_request_head(info, body.len());
    let key = PoolKey::new(&info.origin_host, info.port, info.tls.as_ref());

    if let Some(mut conn) = OriginPool::global().checkout(&key) {
        match send_request(&mut conn, &head_bytes, body).await {
            Ok(head) => return Ok((conn, head)),
            Err(e) => debug!(error = format!("{e:#}"), "复用的 origin 连接已失效，重建连接"),
        }
    }
    let mut conn = OriginConn::connect(&info.origin_host, info.port, info.tls.as_ref()).await?;
    let head = send_request(&mut conn, &head_bytes, body).await?;
    Ok((conn, head))
}

/// 拼 HTTP/1.1 请求头。不发 `Connection: close`，HTTP/1.1 默认 keep-alive，
/// 响应读完后连接可回池复用。
fn build_request_head(info: &RequestInfo, body_len: usize) -> Vec<u8> {
    let mut headers = String::new();
    headers.push_str(&format!("{} {} HTTP/1.1\r\n", info.method, info.path));
    headers.push_str(&format!("Host: {}\r\n", info.host));
    let mut present = Vec::new();
    append_request_headers(&mut headers, &info.metadata, true, &mut present);
    headers.push_str(&format!("Content-Length: {}\r\n", body_len));
    headers.push_str("\r\n");
    headers.into_bytes()
}

async fn send_request(conn: &mut OriginConn, head: &[u8], body: &[u8]) -> Result<OriginHead> {
    conn.writer.write_all(head).await.context("发送请求到 origin 失败")?;
    if !body.is_empty() {
        conn.writer.write_all(body).await.context("发送请求体到 origin 失败")?;
    }
    origin::read_head(conn).await
}

/// WebSocket：发 Upgrade 请求 → 读 origin 的 101 响应头 → 回写 ConnectResponse → 双向裸字节透传。
async fn serve_websocket(
    reader: &mut EdgeReader,
    writer: &mut EdgeWriter,
    info: RequestInfo,
) -> Result<()> {
    // websocket 是长连接 hijack，不走连接池（与官方一致，每次单独拨号）。
    // HTTPS 回源（wss）在此复用 OriginConn 的 TLS 分支。
    let mut upstream = match OriginConn::connect(&info.origin_host, info.port, info.tls.as_ref()).await {
        Ok(s) => s,
        Err(e) => {
            warn!(origin = %info.origin_host, port = info.port, error = %e, "连接 origin 失败，返回 502");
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
    debug!(%info.host, "发送 WebSocket Upgrade 请求到 origin");
    upstream.writer.write_all(headers.as_bytes()).await?;

    // 只读响应头到 \r\n\r\n，绝不 read_to_end（101 后连接保持打开）。
    let head = read_response_head(&mut upstream.reader).await?;
    let (status, response_headers, _) = parse_http_response(&head)?;
    if status != 101 {
        warn!(status, "origin 未返回 101，WebSocket 升级失败");
        write_connect_response(writer, status, &response_headers).await?;
        writer.flush().await?;
        return Ok(());
    }

    debug!("WebSocket 升级成功，进入双向透传");
    write_connect_response(writer, status, &response_headers).await?;
    writer.flush().await?;

    // 握手完成：edge 侧本来就是 futures 流；origin 侧是 boxed tokio 流，
    // 用 compat 转成 futures 后直接双向 copy，BufReader 预读字节不会丢。
    let mut up_read = upstream.reader.compat();
    let mut up_write = upstream.writer.compat_write();

    bridge(reader, writer, &mut up_read, &mut up_write).await?;
    Ok(())
}

/// 单向搬运：每写一块就 flush（边缘写端常带 BufWriter，futures::io::copy 只在 EOF 才 flush，
/// 会把 VLESS 等协议的小包扣住），EOF 后关闭写端以传递半关闭。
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
        w.flush().await?;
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
    metadata: &HashMap<String, String>,
) -> Result<()> {
    let upstream = match TcpStream::connect((host, port)).await {
        Ok(s) => s,
        Err(e) => {
            warn!(origin = %host, port, error = %e, "连接 TCP origin 失败，返回 502");
            write_error(writer, 502, &format!("origin 请求失败: {e}")).await?;
            return Ok(());
        }
    };
    let key = metadata
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("HttpHeader:Sec-WebSocket-Key"))
        .map(|(_, v)| v.as_str());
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
    crate::wsframe::pump(reader, writer, upstream).await
}

/// 把 metadata 里的 HttpHeader:* 追加到请求头。
/// http_mode=true 时过滤掉 hop-by-hop 头；websocket 模式保留原始头（含 Sec-WebSocket-Key）。
fn append_request_headers(
    out: &mut String,
    metadata: &HashMap<String, String>,
    http_mode: bool,
    present: &mut Vec<String>,
) {
    for (key, value) in metadata {
        if let Some(name) = key.strip_prefix("HttpHeader:") {
            let lower = name.to_ascii_lowercase();
            let skip = lower == "host"
                || lower == "content-length"
                || (http_mode
                    && (lower == "connection"
                        || lower == "upgrade"
                        || lower == "sec-websocket-key"
                        || lower == "sec-websocket-version"));
            if !skip {
                present.push(name.to_string());
                out.push_str(&format!("{}: {}\r\n", name, value));
            }
        }
    }
}

/// 从字节流中解析 HTTP 响应：状态行 / 响应头列表 / body。
pub(crate) fn parse_http_response(response: &[u8]) -> Result<(u16, Vec<(String, String)>, &[u8])> {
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
            meta.set_key(&format!("HttpHeader:{}", name));
            meta.set_val(value);
        }
    }
    capnp_futures::serialize::write_message(writer, message).await?;
    Ok(())
}

async fn write_error<W>(writer: &mut W, status: u16, message: &str) -> Result<()>
where
    W: futures::AsyncWrite + Unpin,
{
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
    capnp_futures::serialize::write_message(&mut *writer, capnp_msg).await?;
    writer.flush().await?;
    Ok(())
}
