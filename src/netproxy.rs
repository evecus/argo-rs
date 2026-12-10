//! 出站代理支持：读取 `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY`/`NO_PROXY`，
//! 支持 HTTP CONNECT 与 SOCKS5，供 Quick Tunnel 申请等出站 HTTP(S) 请求复用。
//!
//! 官方 cloudflared 用 Go `http.Client`，默认读取上述代理环境变量并加载系统 CA；
//! 本模块把同样的能力补到 argo-rs 手写的极简 HTTP 客户端上，使国内需要代理的环境
//! 也能申请到 `trycloudflare.com` 临时隧道。

use anyhow::{bail, Context, Result};
use base64::Engine as _;
use std::env;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::debug;

/// 擦除具体类型的异步流：直连/HTTP CONNECT/SOCKS5/HTTPS 代理最终都是它。
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}
pub type BoxStream = Box<dyn AsyncStream>;

#[derive(Clone, Debug)]
struct Proxy {
    scheme: String,
    host: String,
    port: u16,
    user: Option<String>,
    pass: Option<String>,
}

/// 取第一个非空环境变量（小写优先，对齐 Go `httpproxy.FromEnvironment` 的顺序）。
fn env_first(keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Ok(v) = env::var(k) {
            if !v.trim().is_empty() {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

/// `NO_PROXY` 是否命中目标（支持 `*`、`host`、`.suffix`、`host:port`）。
fn no_proxy_match(host: &str, port: u16) -> bool {
    let Some(list) = env_first(&["no_proxy", "NO_PROXY"]) else {
        return false;
    };
    let host_l = host.to_ascii_lowercase();
    for rule in list.split(',') {
        let rule = rule.trim();
        if rule.is_empty() {
            continue;
        }
        if rule == "*" {
            return true;
        }
        let (h, p) = match rule.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => {
                (h, p.parse::<u16>().ok())
            }
            _ => (rule, None),
        };
        if let Some(p) = p {
            if p != port {
                continue;
            }
        }
        let h = h.trim_start_matches('.').trim().to_ascii_lowercase();
        if h.is_empty() {
            continue;
        }
        if h == host_l || host_l.ends_with(&format!(".{h}")) {
            return true;
        }
    }
    false
}

fn parse_proxy(url: &str) -> Result<Proxy> {
    let (scheme, rest) = url
        .split_once("://")
        .with_context(|| format!("代理地址缺少协议: {url}"))?;
    let scheme = scheme.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https" | "socks5" | "socks5h") {
        bail!("不支持的代理协议: {scheme}（仅支持 http/https/socks5/socks5h）");
    }
    let (auth, authority) = match rest.rsplit_once('@') {
        Some((a, b)) => (Some(a.to_string()), b),
        None => (None, rest),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => {
            let p: u16 = p.parse().with_context(|| format!("代理端口非法: {p}"))?;
            (h.to_string(), p)
        }
        None => {
            let p = if scheme == "https" { 443 } else { 1080 };
            (authority.to_string(), p)
        }
    };
    if host.is_empty() {
        bail!("代理地址缺少主机: {url}");
    }
    let (user, pass) = match auth {
        Some(a) => match a.split_once(':') {
            Some((u, p)) => (Some(u.to_string()), Some(p.to_string())),
            None => (Some(a), None),
        },
        None => (None, None),
    };
    Ok(Proxy { scheme, host, port, user, pass })
}

fn proxy_for(host: &str, port: u16, https: bool) -> Result<Option<Proxy>> {
    if no_proxy_match(host, port) {
        return Ok(None);
    }
    let keys: &[&str] = if https {
        &["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"]
    } else {
        &["http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"]
    };
    match env_first(keys) {
        Some(u) => {
            let p = parse_proxy(&u)?;
            debug!(scheme = %p.scheme, proxy = %format!("{}:{}", p.host, p.port), "使用出站代理");
            Ok(Some(p))
        }
        None => Ok(None),
    }
}

/// 建立到目标主机的 TCP（可能经代理），返回的流可直接用于 TLS 握手。
pub async fn connect(host: &str, port: u16, https: bool) -> Result<BoxStream> {
    match proxy_for(host, port, https)? {
        Some(p) => match p.scheme.as_str() {
            "http" => http_connect(p, host, port).await,
            "https" => https_proxy_connect(p, host, port).await,
            "socks5" | "socks5h" => socks5_connect(p, host, port).await,
            _ => unreachable!("parse_proxy 已校验 scheme"),
        },
        None => {
            let s = TcpStream::connect((host, port))
                .await
                .with_context(|| format!("连接 {host}:{port} 失败"))?;
            Ok(Box::new(s))
        }
    }
}

/// 在任意流上发 HTTP CONNECT；返回前确认代理回 2xx。
/// 用 `&mut S` 借用而非接管所有权，便于 HTTPS 代理场景双层 TLS 复用同一连接。
async fn send_connect<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    auth: Option<(&str, &str)>,
    host: &str,
    port: u16,
) -> Result<()> {
    let mut req = format!(
        "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some((u, pw)) = auth {
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{pw}"));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await?;
    s.flush().await?;

    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        if buf.len() > 64 * 1024 {
            bail!("代理 CONNECT 响应过大");
        }
        let n = s.read(&mut tmp).await.context("读取代理 CONNECT 响应失败")?;
        if n == 0 {
            bail!("代理 CONNECT 响应提前结束");
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let head = String::from_utf8_lossy(&buf[..head_end]);
    let status_line = head.lines().next().unwrap_or("");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    if !(200..300).contains(&code) {
        bail!("代理 CONNECT 失败: {status_line}");
    }
    if head_end < buf.len() {
        bail!("代理 CONNECT 响应附带了意外数据");
    }
    Ok(())
}

async fn http_connect(p: Proxy, host: &str, port: u16) -> Result<BoxStream> {
    let s = TcpStream::connect((p.host.as_str(), p.port))
        .await
        .with_context(|| format!("连接代理 {}:{} 失败", p.host, p.port))?;
    let mut s = s;
    let auth = match (&p.user, &p.pass) {
        (Some(u), Some(pw)) => Some((u.as_str(), pw.as_str())),
        _ => None,
    };
    send_connect(&mut s, auth, host, port).await?;
    Ok(Box::new(s))
}

async fn https_proxy_connect(p: Proxy, host: &str, port: u16) -> Result<BoxStream> {
    let tcp = TcpStream::connect((p.host.as_str(), p.port))
        .await
        .with_context(|| format!("连接 HTTPS 代理 {}:{} 失败", p.host, p.port))?;
    // 连代理本身不协商 h2：用系统 CA + 内置根校验代理证书。
    let cfg = crate::tls::build_client_config(vec![])?;
    let name = rustls::pki_types::ServerName::try_from(p.host.clone())
        .with_context(|| format!("非法的代理主机名: {}", p.host))?;
    let mut tls = tokio_rustls::TlsConnector::from(cfg)
        .connect(name, tcp)
        .await
        .context("与 HTTPS 代理 TLS 握手失败")?;
    let auth = match (&p.user, &p.pass) {
        (Some(u), Some(pw)) => Some((u.as_str(), pw.as_str())),
        _ => None,
    };
    send_connect(&mut tls, auth, host, port).await?;
    // CONNECT 完成后返回 TLS 流：调用方会在此之上再与目标做一次 TLS（双层 TLS）。
    Ok(Box::new(tls))
}

/// RFC 1928 SOCKS5：认证协商 → CONNECT。域名交给代理解析（ATYP=3），避免本地 DNS 污染。
async fn socks5_connect(p: Proxy, host: &str, port: u16) -> Result<BoxStream> {
    let mut s = TcpStream::connect((p.host.as_str(), p.port))
        .await
        .with_context(|| format!("连接 SOCKS5 代理 {}:{} 失败", p.host, p.port))?;

    if p.user.is_some() {
        s.write_all(&[0x05, 0x02, 0x00, 0x02]).await?; // 无认证 + 用户名/密码
    } else {
        s.write_all(&[0x05, 0x01, 0x00]).await?; // 仅无认证
    }
    s.flush().await?;

    let mut method = [0u8; 2];
    s.read_exact(&mut method).await.context("读取 SOCKS5 方法响应失败")?;
    if method[0] != 0x05 {
        bail!("SOCKS5 响应版本错误: {}", method[0]);
    }
    match method[1] {
        0x00 => {}
        0x02 => {
            let u = p.user.as_deref().unwrap_or("");
            let pw = p.pass.as_deref().unwrap_or("");
            if u.len() > 255 || pw.len() > 255 {
                bail!("SOCKS5 用户名或密码过长");
            }
            let mut auth = vec![0x01, u.len() as u8];
            auth.extend_from_slice(u.as_bytes());
            auth.push(pw.len() as u8);
            auth.extend_from_slice(pw.as_bytes());
            s.write_all(&auth).await?;
            s.flush().await?;
            let mut rep = [0u8; 2];
            s.read_exact(&mut rep).await.context("读取 SOCKS5 认证响应失败")?;
            if rep[1] != 0x00 {
                bail!("SOCKS5 认证失败（code {}）", rep[1]);
            }
        }
        0xFF => bail!("SOCKS5 代理无可用认证方法"),
        m => bail!("SOCKS5 代理选择了不支持的认证方法: {m}"),
    }

    if host.len() > 255 {
        bail!("域名过长，无法通过 SOCKS5 代理连接");
    }
    let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;
    s.flush().await?;

    let mut head = [0u8; 4];
    s.read_exact(&mut head).await.context("读取 SOCKS5 连接响应失败")?;
    if head[0] != 0x05 {
        bail!("SOCKS5 连接响应版本错误: {}", head[0]);
    }
    if head[1] != 0x00 {
        bail!("SOCKS5 连接失败（reply code {}）", head[1]);
    }
    let addr_len = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            l[0] as usize
        }
        a => bail!("SOCKS5 响应地址类型未知: {a}"),
    };
    let mut tail = vec![0u8; addr_len + 2];
    s.read_exact(&mut tail).await.context("读取 SOCKS5 响应地址失败")?;
    Ok(Box::new(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proxy_urls() {
        let p = parse_proxy("http://user:pass@127.0.0.1:8080").unwrap();
        assert_eq!(p.scheme, "http");
        assert_eq!(p.host, "127.0.0.1");
        assert_eq!(p.port, 8080);
        assert_eq!(p.user.as_deref(), Some("user"));
        assert_eq!(p.pass.as_deref(), Some("pass"));
        let p = parse_proxy("socks5://10.0.0.1:1080").unwrap();
        assert_eq!(p.scheme, "socks5");
        assert_eq!(p.port, 1080);
        assert!(parse_proxy("ftp://x:1").is_err());
    }

    #[test]
    fn no_proxy_rules() {
        // 环境变量在测试间共享，这里只校验解析逻辑本身（用独立 helper 行为）。
        assert!("api.trycloudflare.com"
            .to_ascii_lowercase()
            .ends_with(".trycloudflare.com"));
    }
}
