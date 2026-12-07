//! 本地配置文件模式（官方 locally-managed tunnel）与 Quick Tunnel（trycloudflare.com）。
//!
//! 配置文件字段与官方 `config.yml` 一致：`tunnel`、`credentials-file`、`ingress`、
//! `originRequest`，以及 `protocol` / `region` / `ha-connections` / `grace-period` /
//! `metrics` / `loglevel` / `logfile`。凭据文件即官方 `<TunnelID>.json`：
//! `{"AccountTag":..,"TunnelSecret":"<base64>","TunnelID":"<uuid>","Endpoint":""}`。
//!
//! ingress 校验规则对齐官方 `ingress.validateRule`：最后一条必须是 catch-all（无 hostname/path
//! 或 hostname 为 `*`），非最后一条不得是 catch-all，hostname 不含端口，`*` 只能在开头。

use crate::token::TunnelToken;
use anyhow::{bail, Context, Result};
use base64::Engine;
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

/// 官方 Quick Tunnel 服务地址（`--quick-service` 默认值）。
pub const DEFAULT_QUICK_SERVICE: &str = "https://api.trycloudflare.com";
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_RESPONSE: usize = 1 << 20;

pub const DISCLAIMER: &str = "Thank you for trying Cloudflare Tunnel. Doing so, without a Cloudflare account, is a quick way to experiment and try it out. However, be aware that these account-less Tunnels have no uptime guarantee, are subject to the Cloudflare Online Services Terms of Use (https://www.cloudflare.com/website-terms/), and Cloudflare reserves the right to investigate your use of Tunnels for violations of such terms. If you intend to use Tunnels in production you should use a pre-created named tunnel by following: https://developers.cloudflare.com/cloudflare-one/connections/connect-apps";

// ───────────────────────── 本地配置文件 ─────────────────────────

/// 解析后的 config.yml（只保留本实现用到的字段）。
#[derive(Debug, Default)]
pub struct LocalConfig {
    pub path: PathBuf,
    pub tunnel: Option<String>,
    pub credentials_file: Option<PathBuf>,
    /// `{"ingress":[..],"originRequest":{..}}`，可直接交给 `ConfigStore::update`。
    pub ingress_json: Option<serde_json::Value>,
    pub protocol: Option<String>,
    pub region: Option<String>,
    pub ha_connections: Option<u8>,
    pub grace_period: Option<String>,
    pub metrics: Option<String>,
    pub loglevel: Option<String>,
    pub logfile: Option<PathBuf>,
}

/// 官方默认配置目录（`config.DefaultConfigSearchDirectories`）。
pub fn default_config_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        let home = PathBuf::from(home);
        dirs.push(home.join(".cloudflared"));
        dirs.push(home.join(".cloudflare-warp"));
        dirs.push(home.join("cloudflare-warp"));
    }
    dirs.push(PathBuf::from("/etc/cloudflared"));
    dirs.push(PathBuf::from("/usr/local/etc/cloudflared"));
    dirs
}

/// 在默认目录里找 config.yml / config.yaml。
pub fn find_default_config() -> Option<PathBuf> {
    for dir in default_config_dirs() {
        for name in ["config.yml", "config.yaml"] {
            let p = dir.join(name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

impl LocalConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("读取配置文件失败: {}", path.display()))?;
        let mut cfg = Self::parse(&text).with_context(|| format!("解析配置文件失败: {}", path.display()))?;
        cfg.path = path.to_path_buf();
        Ok(cfg)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let doc: serde_json::Value = if text.trim().is_empty() {
            serde_json::Value::Object(Default::default())
        } else {
            serde_yaml::from_str(text).context("不是合法的 YAML")?
        };
        let obj = doc.as_object().context("配置文件顶层必须是映射")?;
        let s = |k: &str| -> Option<String> {
            obj.get(k).and_then(|v| match v {
                serde_json::Value::String(s) if !s.is_empty() => Some(s.clone()),
                serde_json::Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
        };

        let ha_connections = match obj.get("ha-connections") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => {
                let n = v.as_u64().filter(|n| (1..=8).contains(n));
                Some(n.context("ha-connections 必须是 1 到 8 的整数")? as u8)
            }
        };
        if let Some(p) = s("protocol") {
            if !matches!(p.as_str(), "auto" | "quic" | "http2") {
                bail!("protocol 只能是 auto / quic / http2，当前: {p}");
            }
        }

        let mut ingress_json = None;
        if obj.contains_key("ingress") {
            let mut m = serde_json::Map::new();
            m.insert("ingress".into(), obj["ingress"].clone());
            if let Some(o) = obj.get("originRequest") {
                m.insert("originRequest".into(), o.clone());
            }
            let v = serde_json::Value::Object(m);
            validate_ingress(&v)?;
            ingress_json = Some(v);
        }

        Ok(Self {
            path: PathBuf::new(),
            tunnel: s("tunnel"),
            credentials_file: s("credentials-file").map(PathBuf::from),
            ingress_json,
            protocol: s("protocol"),
            region: s("region"),
            ha_connections,
            grace_period: s("grace-period"),
            metrics: s("metrics"),
            loglevel: s("loglevel"),
            logfile: s("logfile").map(PathBuf::from),
        })
    }

    /// 找凭据文件：命令行 > 配置文件 `credentials-file` > `<tunnel>.json`
    /// （先配置文件所在目录，再官方默认目录）。
    pub fn find_credentials(&self, cli: Option<&Path>) -> Result<PathBuf> {
        if let Some(p) = cli {
            return Ok(p.to_path_buf());
        }
        if let Some(p) = &self.credentials_file {
            // 相对路径按配置文件所在目录解析。
            return Ok(if p.is_relative() {
                self.path.parent().map(|d| d.join(p)).unwrap_or_else(|| p.clone())
            } else {
                p.clone()
            });
        }
        let id = self
            .tunnel
            .as_deref()
            .context("配置文件缺少 `tunnel`，且未指定 credentials-file")?;
        let id: Uuid = id
            .parse()
            .with_context(|| format!("tunnel 必须是隧道 UUID（不支持按名称查找），当前: {id}"))?;
        let mut dirs: Vec<PathBuf> = self.path.parent().map(|d| vec![d.to_path_buf()]).unwrap_or_default();
        dirs.extend(default_config_dirs());
        for d in dirs {
            let p = d.join(format!("{id}.json"));
            if p.is_file() {
                return Ok(p);
            }
        }
        bail!("找不到凭据文件 {id}.json，请用 --credentials-file 或配置文件 credentials-file 指定")
    }
}

#[derive(Deserialize)]
struct CredentialsFile {
    #[serde(rename = "AccountTag")]
    account_tag: String,
    #[serde(rename = "TunnelSecret")]
    tunnel_secret: String,
    #[serde(rename = "TunnelID")]
    tunnel_id: Uuid,
    #[serde(rename = "Endpoint", default)]
    endpoint: Option<String>,
}

/// 读取官方凭据文件，转成内部统一使用的 `TunnelToken`。
pub fn load_credentials(path: &Path) -> Result<TunnelToken> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("读取凭据文件失败: {}", path.display()))?;
    parse_credentials(&text).with_context(|| format!("解析凭据文件失败: {}", path.display()))
}

pub fn parse_credentials(text: &str) -> Result<TunnelToken> {
    let c: CredentialsFile = serde_json::from_str(text).context("不是合法的凭据 JSON")?;
    anyhow::ensure!(!c.account_tag.is_empty(), "凭据缺少 AccountTag");
    base64::engine::general_purpose::STANDARD
        .decode(&c.tunnel_secret)
        .context("TunnelSecret 不是合法的 base64")?;
    Ok(TunnelToken {
        account_tag: c.account_tag,
        secret_b64: c.tunnel_secret,
        tunnel_id: c.tunnel_id,
        endpoint: c.endpoint.filter(|e| !e.is_empty()),
    })
}

/// 按官方规则校验 ingress（结构层面；service 语义由 `ConfigStore` 解析时再校验）。
pub fn validate_ingress(v: &serde_json::Value) -> Result<()> {
    let rules = v
        .get("ingress")
        .and_then(|r| r.as_array())
        .context("ingress 必须是列表")?;
    if rules.is_empty() {
        bail!("配置文件里的 ingress 为空");
    }
    for (i, r) in rules.iter().enumerate() {
        let get = |k: &str| r.get(k).and_then(|x| x.as_str()).unwrap_or("");
        let (host, path, service) = (get("hostname"), get("path"), get("service"));
        if service.is_empty() {
            bail!("第 {} 条 ingress 缺少 service", i + 1);
        }
        if host.contains(':') {
            bail!("第 {} 条 ingress 的 hostname 不能包含端口: {host}", i + 1);
        }
        if host.rfind('*').is_some_and(|p| p > 0) {
            bail!("第 {} 条 ingress 的 hostname 里 `*` 只能出现在开头: {host}", i + 1);
        }
        let catch_all = (host.is_empty() || host == "*") && path.is_empty();
        let last = i == rules.len() - 1;
        if last && !catch_all {
            bail!("最后一条 ingress 必须匹配所有请求（不能有 hostname / path 过滤）");
        }
        if !last && catch_all {
            bail!("第 {} 条 ingress 是 catch-all，只有最后一条可以是", i + 1);
        }
    }
    Ok(())
}

/// `--url X` 等价的单条 catch-all ingress。
pub fn single_origin_ingress(url: &str) -> serde_json::Value {
    serde_json::json!({ "ingress": [ { "service": url } ] })
}

// ───────────────────────── Quick Tunnel ─────────────────────────

#[derive(Debug)]
pub struct QuickTunnel {
    pub token: TunnelToken,
    /// 如 `xxx.trycloudflare.com`（不含 scheme）。
    pub hostname: String,
}

impl QuickTunnel {
    pub fn url(&self) -> String {
        if self.hostname.starts_with("https://") {
            self.hostname.clone()
        } else {
            format!("https://{}", self.hostname)
        }
    }
}

#[derive(Deserialize, Default)]
struct QuickResponse {
    #[serde(default)]
    success: bool,
    #[serde(default)]
    result: QuickResult,
    #[serde(default)]
    errors: Vec<QuickError>,
}

#[derive(Deserialize, Default)]
struct QuickResult {
    #[serde(default)]
    id: String,
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    account_tag: String,
    #[serde(default)]
    secret: String,
}

#[derive(Deserialize)]
struct QuickError {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    message: String,
}

/// 向 `{service}/tunnel` 申请一个无账号的临时隧道（对齐官方 `RunQuickTunnel`）。
pub async fn provision_quick_tunnel(service: &str) -> Result<QuickTunnel> {
    let url = format!("{}/tunnel", service.trim_end_matches('/'));
    let (status, body) = tokio::time::timeout(HTTP_TIMEOUT, http_post(&url))
        .await
        .map_err(|_| anyhow::anyhow!("申请 Quick Tunnel 超时"))?
        .context("申请 Quick Tunnel 失败")?;
    decode_quick_response(status, &body)
}

fn format_errors(errors: &[QuickError]) -> String {
    errors
        .iter()
        .map(|e| format!("[{}] {}", e.code, e.message))
        .collect::<Vec<_>>()
        .join("; ")
}

fn decode_quick_response(status: u16, body: &[u8]) -> Result<QuickTunnel> {
    let data: Result<QuickResponse, _> = serde_json::from_slice(body);
    if !(200..300).contains(&status) {
        if let Ok(d) = &data {
            if !d.errors.is_empty() {
                bail!("quick tunnel provisioning failed with status {status}: {}", format_errors(&d.errors));
            }
        }
        let snippet: String = String::from_utf8_lossy(body).trim().chars().take(200).collect();
        let hint = if status == 429 {
            "（被限流：Quick Tunnel 按出口 IP 限制申请频率，共用出口/VPN/机房 IP 或短时间多次申请都容易触发。\
             请等几分钟重试、换一个出口 IP，或改用 token / 本地配置文件模式）"
        } else {
            ""
        };
        if snippet.is_empty() {
            bail!("quick tunnel provisioning failed with status {status}{hint}");
        }
        bail!("quick tunnel provisioning failed with status {status}{hint}: {snippet}");
    }
    let data = data.context("无法解析 Quick Tunnel 响应")?;
    if !data.errors.is_empty() {
        bail!("quick tunnel provisioning failed: {}", format_errors(&data.errors));
    }
    if !data.success {
        bail!("quick tunnel provisioning failed");
    }
    let r = data.result;
    let tunnel_id: Uuid = r.id.parse().context("Quick Tunnel ID 不是合法 UUID")?;
    base64::engine::general_purpose::STANDARD
        .decode(&r.secret)
        .context("Quick Tunnel secret 不是合法的 base64")?;
    anyhow::ensure!(!r.hostname.is_empty(), "Quick Tunnel 响应缺少 hostname");
    Ok(QuickTunnel {
        token: TunnelToken {
            account_tag: r.account_tag,
            secret_b64: r.secret,
            tunnel_id,
            endpoint: None,
        },
        hostname: r.hostname,
    })
}

/// 极简 POST（空 JSON 请求体）：https 优先协商 HTTP/2（与官方 Go 客户端、curl 一致），
/// 对端不支持再退回 HTTP/1.1；http 地址走 HTTP/1.1。响应上限 1MiB。
async fn http_post(url: &str) -> Result<(u16, Vec<u8>)> {
    let uri: http::Uri = url.parse().with_context(|| format!("非法的 URL: {url}"))?;
    let tls = match uri.scheme_str() {
        Some("https") => true,
        Some("http") => false,
        _ => bail!("quick-service 只支持 http(s) 地址: {url}"),
    };
    let host = uri.host().context("URL 缺少主机名")?.to_string();
    let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
    let tcp = tokio::net::TcpStream::connect((host.as_str(), port))
        .await
        .with_context(|| format!("连接 {host}:{port} 失败"))?;
    if !tls {
        return http1_post(tcp, &uri).await;
    }
    let cfg = crate::tls::build_client_config(vec![b"h2".to_vec(), b"http/1.1".to_vec()])?;
    let name = rustls::pki_types::ServerName::try_from(host.clone())
        .with_context(|| format!("非法的 TLS 主机名: {host}"))?;
    let s = tokio_rustls::TlsConnector::from(cfg).connect(name, tcp).await.context("TLS 握手失败")?;
    if s.get_ref().1.alpn_protocol() == Some(b"h2".as_slice()) {
        h2_post(s, &uri).await
    } else {
        http1_post(s, &uri).await
    }
}

fn user_agent() -> String {
    format!("argo-rs/{}", env!("CARGO_PKG_VERSION"))
}

async fn http1_post<S>(mut s: S, uri: &http::Uri) -> Result<(u16, Vec<u8>)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\nUser-Agent: {ua}\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        authority = uri.authority().map(|a| a.as_str()).unwrap_or(""),
        ua = user_agent(),
    );
    s.write_all(req.as_bytes()).await?;
    s.flush().await?;
    let mut raw = Vec::new();
    (&mut s).take(MAX_RESPONSE as u64 + 1).read_to_end(&mut raw).await.ok();
    if raw.len() > MAX_RESPONSE {
        bail!("quick tunnel provisioning response exceeds maximum size");
    }
    split_response(&raw)
}

async fn h2_post<S>(io: S, uri: &http::Uri) -> Result<(u16, Vec<u8>)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (send, conn) = ::h2::client::handshake(io).await.context("HTTP/2 握手失败")?;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    let result = async {
        let mut send = send.ready().await.context("HTTP/2 连接不可用")?;
        let req = http::Request::builder()
            .method("POST")
            .uri(uri.clone())
            .header("content-type", "application/json")
            .header("user-agent", user_agent())
            .header("accept", "application/json")
            .header("content-length", "0")
            .body(())?;
        let (resp, _) = send.send_request(req, true).context("发送 HTTP/2 请求失败")?;
        let resp = resp.await.context("等待 HTTP/2 响应失败")?;
        let status = resp.status().as_u16();
        let mut body = resp.into_body();
        let mut out = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.context("读取 HTTP/2 响应体失败")?;
            body.flow_control().release_capacity(chunk.len()).ok();
            out.extend_from_slice(&chunk);
            if out.len() > MAX_RESPONSE {
                bail!("quick tunnel provisioning response exceeds maximum size");
            }
        }
        Ok((status, out))
    }
    .await;
    driver.abort();
    result
}

/// 拆出状态码与（已解 chunked 的）响应体。
fn split_response(raw: &[u8]) -> Result<(u16, Vec<u8>)> {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("HTTP 响应缺少头部结束符")?;
    let head = String::from_utf8_lossy(&raw[..end]);
    let body = &raw[end + 4..];
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .context("非法的 HTTP 状态行")?;
    let chunked = lines.any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
        })
    });
    Ok((status, if chunked { dechunk(body)? } else { body.to_vec() }))
}

fn dechunk(mut b: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let nl = b.windows(2).position(|w| w == b"\r\n").context("chunked 响应被截断")?;
        let size_str = String::from_utf8_lossy(&b[..nl]);
        let size = usize::from_str_radix(size_str.split(';').next().unwrap_or("").trim(), 16)
            .context("非法的 chunk 长度")?;
        b = &b[nl + 2..];
        if size == 0 {
            return Ok(out);
        }
        anyhow::ensure!(b.len() >= size + 2, "chunked 响应被截断");
        out.extend_from_slice(&b[..size]);
        b = &b[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CFG: &str = r#"
tunnel: 00000000-0000-0000-0000-000000000001
credentials-file: creds.json
protocol: http2
ha-connections: 2
grace-period: 10s
originRequest:
  connectTimeout: 5s
ingress:
  - hostname: a.example.com
    service: http://localhost:8080
  - hostname: "*.example.com"
    path: ^/api
    service: https://localhost:8443
    originRequest:
      noTLSVerify: true
  - service: http_status:404
"#;

    #[test]
    fn parses_official_style_config() {
        let c = LocalConfig::parse(CFG).unwrap();
        assert_eq!(c.tunnel.as_deref(), Some("00000000-0000-0000-0000-000000000001"));
        assert_eq!(c.protocol.as_deref(), Some("http2"));
        assert_eq!(c.ha_connections, Some(2));
        assert_eq!(c.grace_period.as_deref(), Some("10s"));
        let ing = c.ingress_json.unwrap();
        assert_eq!(ing["ingress"].as_array().unwrap().len(), 3);
        assert_eq!(ing["originRequest"]["connectTimeout"], "5s");
        // 能被现有 ConfigStore 直接消化。
        let store = crate::config::ConfigStore::new();
        let (_, err) = store.update(0, serde_json::to_vec(&ing).unwrap().as_slice());
        assert!(err.is_none(), "{err:?}");
    }

    #[test]
    fn ingress_validation_rules() {
        let v = |s: &str| validate_ingress(&serde_json::from_str(s).unwrap());
        assert!(v(r#"{"ingress":[{"service":"http://a"}]}"#).is_ok());
        // 最后一条不是 catch-all
        assert!(v(r#"{"ingress":[{"hostname":"a.com","service":"http://a"}]}"#).is_err());
        // 非最后一条是 catch-all
        assert!(v(r#"{"ingress":[{"service":"http://a"},{"service":"http://b"}]}"#).is_err());
        // hostname 带端口 / 通配符不在开头 / 空列表 / 缺 service
        assert!(v(r#"{"ingress":[{"hostname":"a.com:80","service":"http://a"},{"service":"http_status:404"}]}"#).is_err());
        assert!(v(r#"{"ingress":[{"hostname":"a.*.com","service":"http://a"},{"service":"http_status:404"}]}"#).is_err());
        assert!(v(r#"{"ingress":[]}"#).is_err());
        assert!(v(r#"{"ingress":[{"hostname":"a.com"},{"service":"http_status:404"}]}"#).is_err());
        // hostname="*" 且无 path 也算 catch-all
        assert!(v(r#"{"ingress":[{"hostname":"*","service":"http://a"}]}"#).is_ok());
    }

    #[test]
    fn rejects_bad_values() {
        assert!(LocalConfig::parse("protocol: tcp").is_err());
        assert!(LocalConfig::parse("ha-connections: 9").is_err());
        assert!(LocalConfig::parse("- a\n- b").is_err());
        assert!(LocalConfig::parse("").is_ok());
    }

    #[test]
    fn parses_credentials_file() {
        let j = r#"{"AccountTag":"abc","TunnelSecret":"c2VjcmV0","TunnelID":"00000000-0000-0000-0000-000000000001","Endpoint":""}"#;
        let t = parse_credentials(j).unwrap();
        assert_eq!(t.account_tag, "abc");
        assert_eq!(t.secret().unwrap(), b"secret");
        assert!(t.endpoint.is_none());
        assert!(parse_credentials(r#"{"AccountTag":"a","TunnelSecret":"!!","TunnelID":"00000000-0000-0000-0000-000000000001"}"#).is_err());
    }

    #[test]
    fn relative_credentials_resolve_next_to_config() {
        let mut c = LocalConfig::parse("credentials-file: creds.json").unwrap();
        c.path = PathBuf::from("/etc/x/config.yml");
        assert_eq!(c.find_credentials(None).unwrap(), PathBuf::from("/etc/x/creds.json"));
        assert_eq!(
            c.find_credentials(Some(Path::new("/o.json"))).unwrap(),
            PathBuf::from("/o.json")
        );
    }

    #[test]
    fn quick_response_decoding() {
        let ok = br#"{"success":true,"result":{"id":"00000000-0000-0000-0000-000000000001","name":"n","hostname":"foo.trycloudflare.com","account_tag":"acc","secret":"c2VjcmV0"}}"#;
        let q = decode_quick_response(200, ok).unwrap();
        assert_eq!(q.url(), "https://foo.trycloudflare.com");
        assert_eq!(q.token.secret().unwrap(), b"secret");
        let err = br#"{"success":false,"errors":[{"code":1015,"message":"rate limited"}]}"#;
        let e = decode_quick_response(429, err).unwrap_err().to_string();
        assert!(e.contains("429") && e.contains("rate limited"), "{e}");
        assert!(decode_quick_response(200, br#"{"success":false}"#).is_err());
        // 非 JSON 的 429（如 WAF 页面）：带提示和响应片段。
        let e = decode_quick_response(429, b"error code: 1015").unwrap_err().to_string();
        assert!(e.contains("限流") && e.contains("1015"), "{e}");
    }

    #[test]
    fn http_response_splitting_and_chunked() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;x=1\r\n world\r\n0\r\n\r\n";
        let (s, b) = split_response(raw).unwrap();
        assert_eq!((s, b.as_slice()), (200, &b"hello world"[..]));
        let raw = b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok";
        assert_eq!(split_response(raw).unwrap(), (201, b"ok".to_vec()));
        assert!(split_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhe").is_err());
    }

    /// 端到端：本地起一个假的 quick-service，走完整的 HTTP 申请与解析流程。
    #[tokio::test]
    async fn provisions_against_local_fake_service() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(req.starts_with("POST /tunnel HTTP/1.1"), "{req}");
            assert!(req.contains("Content-Type: application/json"));
            let body = r#"{"success":true,"result":{"id":"00000000-0000-0000-0000-000000000002","hostname":"bar.trycloudflare.com","account_tag":"acc","secret":"c2VjcmV0"}}"#;
            let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
            s.write_all(resp.as_bytes()).await.unwrap();
        });
        let q = provision_quick_tunnel(&format!("http://127.0.0.1:{port}")).await.unwrap();
        assert_eq!(q.hostname, "bar.trycloudflare.com");
        assert_eq!(q.token.tunnel_id.to_string(), "00000000-0000-0000-0000-000000000002");
    }

    /// HTTP/2 路径：内存管道上跑一个 h2 server，校验方法、路径、头与响应解析。
    #[tokio::test]
    async fn h2_post_roundtrip() {
        let (c, srv) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut conn = ::h2::server::handshake(srv).await.unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            assert_eq!(req.method(), "POST");
            assert_eq!(req.uri().path(), "/tunnel");
            assert_eq!(req.headers()["content-type"], "application/json");
            assert!(req.headers()["user-agent"].to_str().unwrap().starts_with("argo-rs/"));
            let resp = http::Response::builder().status(429).body(()).unwrap();
            let mut s = respond.send_response(resp, false).unwrap();
            s.send_data(bytes::Bytes::from_static(b"{\"errors\":[{\"code\":1015,\"message\":\"slow\"}]}"), true).unwrap();
            // 保持连接直到客户端结束。
            while conn.accept().await.is_some() {}
        });
        let uri: http::Uri = "https://example.test/tunnel".parse().unwrap();
        let (status, body) = h2_post(c, &uri).await.unwrap();
        assert_eq!(status, 429);
        let e = decode_quick_response(status, &body).unwrap_err().to_string();
        assert!(e.contains("429") && e.contains("slow"), "{e}");
    }
}
