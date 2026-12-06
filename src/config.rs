//! 远程下发的 ingress 配置（Cloudflare 控制台里配置的 Public Hostname 路由）。
//!
//! edge 在隧道注册后通过 `updateConfiguration`（QUIC: capnp RPC；HTTP/2: `update-configuration`
//! 请求）推送 JSON：
//! `{"ingress":[{"hostname":"a.example.com","path":"^/api","service":"http://localhost:3000",
//!   "originRequest":{"httpHostHeader":"x"}}, {"service":"http_status:404"}], "originRequest":{...}}`
//! 语义与官方 cloudflared 一致：按顺序取第一条匹配规则，都不匹配则用最后一条；
//! 未收到任何配置前，所有请求返回 503（与官方默认一致）。
//!
//! 仅支持 `http://host[:port]`、`https://host[:port]`、`http_status:NNN`、
//! `unix:/path/to/socket`，以及 `tcp://` / `ssh://` / `rdp://` / `smb://`（本地 TCP over WebSocket）。
//! 其它 service（socks-proxy/warp/…）会在匹配到时返回 502 并打日志。

use anyhow::{anyhow, bail, Result};
use regex::Regex;
use serde::Deserialize;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tracing::{info, warn};

/// HTTPS 回源的 TLS 参数，字段名对齐官方 ingress.RequestConfig。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct OriginTls {
    /// 覆盖 SNI 主机名（官方 originServerName）。
    pub server_name: Option<String>,
    /// 跳过证书校验（官方 noTLSVerify）。
    pub no_verify: bool,
    /// 自定义 CA 池：PEM 路径或内联 PEM（官方 caPool 为路径，两者都接受）。
    pub ca_pool: Option<String>,
}

/// originRequest 中可生效的回源行为参数（对齐官方 ingress.RequestConfig 常用字段）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginSettings {
    /// 连接超时（官方 connectTimeout，默认 30s）。
    pub connect_timeout: Duration,
    /// TLS 握手超时（官方 tlsTimeout，默认 10s）。
    pub tls_timeout: Duration,
    /// TCP keepalive 间隔（官方 tcpKeepAlive，默认 30s）。
    pub tcp_keep_alive: Duration,
    /// 禁止对 origin 使用 chunked 请求体（官方 disableChunkedEncoding）。
    pub disable_chunked_encoding: bool,
    /// keep-alive 连接的空闲超时（官方 keepAliveTimeout，默认 90s）。
    pub keep_alive_timeout: Duration,
    /// 与 origin 之间使用 HTTP/2（官方 http2Origin / Go ForceAttemptHTTP2）。
    /// 仅 HTTPS 回源生效（Go transport 经 ALPN h2 协商；明文回源仍是 HTTP/1.1）。
    pub http2_origin: bool,
}

impl Default for OriginSettings {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(30),
            tls_timeout: Duration::from_secs(10),
            tcp_keep_alive: Duration::from_secs(30),
            disable_chunked_encoding: false,
            keep_alive_timeout: Duration::from_secs(90),
            http2_origin: false,
        }
    }
}

impl OriginTls {
    /// 连接池 key 中的 TLS 指纹：不同 TLS 参数不能复用同一条连接。
    pub fn fingerprint(&self) -> String {
        format!(
            "{}|{}|{}",
            self.server_name.as_deref().unwrap_or(""),
            self.no_verify,
            self.ca_pool.as_deref().unwrap_or("")
        )
    }
}

/// 解析 Go 风格 duration（"30s"、"1m500ms"、"5" 视为秒）。
pub fn parse_go_duration(s: &str) -> Result<Duration> {
    let s = s.trim();
    if s.is_empty() {
        bail!("空的时间串");
    }
    let mut total = Duration::ZERO;
    let mut rest = s;
    while !rest.is_empty() {
        let digits_len = rest.bytes().take_while(|b| b.is_ascii_digit() || *b == b'.').count();
        if digits_len == 0 {
            bail!("非法的时间串: {s}");
        }
        let (num, after_num) = rest.split_at(digits_len);
        let value: f64 = num.parse().map_err(|_| anyhow!("非法的时间数值: {s}"))?;
        // 单位是连续的字母（µ 视作字母），如 "ms"、"s"、"m"、"h"。
        let unit_end = after_num
            .char_indices()
            .find(|(_, c)| !(c.is_alphabetic() || *c == 'µ'))
            .map(|(i, _)| i)
            .unwrap_or(after_num.len());
        let mult = match &after_num[..unit_end] {
            "ns" => 1e-9,
            "us" | "µs" => 1e-6,
            "ms" => 1e-3,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            _ => bail!("不支持的时间单位: {s}"),
        };
        if mult == 0.0 || !value.is_finite() {
            bail!("非法的时间串: {s}");
        }
        total += Duration::from_secs_f64(value * mult);
        rest = &after_num[unit_end..];
    }
    Ok(total)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Service {
    Http {
        host: String,
        port: u16,
        /// None = 明文 HTTP；Some = HTTPS 回源（含 TLS 参数）。
        tls: Option<OriginTls>,
    },
    /// 本地 TCP 服务，edge 通过 WebSocket 连接接入（tcp/ssh/rdp/smb）。
    Tcp { host: String, port: u16 },
    /// 本地 unix socket 服务（官方 unix:/path/to/socket）。
    Unix { path: String },
    Status(u16),
    Unsupported(String),
}

/// 路由解析结果：转发目标 + 可选的 Host 头覆盖（originRequest.httpHostHeader）
/// + 回源行为参数（originRequest connectTimeout/tcpKeepAlive/disableChunkedEncoding 等）。
#[derive(Debug, Clone)]
pub struct Target {
    pub service: Service,
    pub host_header: Option<String>,
    pub settings: OriginSettings,
}

#[derive(Debug)]
struct Rule {
    hostname: String,
    path: Option<Regex>,
    service: Service,
    host_header: Option<String>,
    settings: OriginSettings,
}

impl Rule {
    fn matches(&self, host: &str, path: &str) -> bool {
        // 官方 rules.hostname 的匹配：大小写不敏感（parse 时已统一小写），
        // 不含端口号（resolve 侧 normalize_host 已剥离）；`*.example.com` 只匹配一级子域。
        let host_ok = self.hostname.is_empty()
            || self.hostname == "*"
            || self.hostname == host
            || (self.hostname.starts_with("*.") && {
                let suffix = &self.hostname[1..]; // ".example.com"
                host.len() > suffix.len()
                    && host.ends_with(suffix)
                    // 一级子域：`.suffix` 之前的标签里不能再有 `.`
                    && !host[..host.len() - suffix.len()].contains('.')
            });
        host_ok && self.path.as_ref().map_or(true, |re| re.is_match(path))
    }
}

struct State {
    version: i32,
    rules: Arc<Vec<Rule>>,
}

pub struct ConfigStore {
    inner: RwLock<State>,
}

#[derive(Deserialize, Default, Clone)]
struct OriginRequestJson {
    #[serde(default, rename = "httpHostHeader")]
    http_host_header: Option<String>,
    #[serde(default, rename = "originServerName")]
    origin_server_name: Option<String>,
    #[serde(default, rename = "noTLSVerify")]
    no_tls_verify: bool,
    #[serde(default, rename = "caPool")]
    ca_pool: Option<String>,
    #[serde(default, rename = "connectTimeout")]
    connect_timeout: Option<String>,
    #[serde(default, rename = "tlsTimeout")]
    tls_timeout: Option<String>,
    #[serde(default, rename = "tcpKeepAlive")]
    tcp_keep_alive: Option<String>,
    #[serde(default, rename = "keepAliveTimeout")]
    keep_alive_timeout: Option<String>,
    #[serde(default, rename = "disableChunkedEncoding")]
    disable_chunked_encoding: bool,
    #[serde(default, rename = "http2Origin")]
    http2_origin: bool,
}

/// 合并全局与单条规则的 originRequest 参数（单条优先）。
fn merged_request_config(
    rule: Option<&OriginRequestJson>,
    global: Option<&OriginRequestJson>,
) -> (OriginTls, OriginSettings) {
    let pick = |f: fn(&OriginRequestJson) -> Option<String>| -> Option<String> {
        rule.and_then(f).or_else(|| global.and_then(f))
    };
    let server_name = pick(|o| o.origin_server_name.clone());
    let ca_pool = pick(|o| o.ca_pool.clone());
    let no_verify = rule.map(|o| o.no_tls_verify).unwrap_or(false)
        || global.map(|o| o.no_tls_verify).unwrap_or(false);
    let tls = OriginTls {
        server_name,
        no_verify,
        ca_pool,
    };

    let mut settings = OriginSettings::default();
    if let Some(d) = pick(|o| o.connect_timeout.clone())
        .and_then(|s| parse_go_duration(&s).map_err(|e| warn!(error = %e, "非法的 connectTimeout")).ok())
    {
        settings.connect_timeout = d;
    }
    if let Some(d) = pick(|o| o.tls_timeout.clone())
        .and_then(|s| parse_go_duration(&s).map_err(|e| warn!(error = %e, "非法的 tlsTimeout")).ok())
    {
        settings.tls_timeout = d;
    }
    if let Some(d) = pick(|o| o.tcp_keep_alive.clone())
        .and_then(|s| parse_go_duration(&s).map_err(|e| warn!(error = %e, "非法的 tcpKeepAlive")).ok())
    {
        settings.tcp_keep_alive = d;
    }
    if let Some(d) = pick(|o| o.keep_alive_timeout.clone())
        .and_then(|s| parse_go_duration(&s).map_err(|e| warn!(error = %e, "非法的 keepAliveTimeout")).ok())
    {
        settings.keep_alive_timeout = d;
    }
    settings.disable_chunked_encoding = rule.map(|o| o.disable_chunked_encoding).unwrap_or(false)
        || global.map(|o| o.disable_chunked_encoding).unwrap_or(false);
    settings.http2_origin = rule.map(|o| o.http2_origin).unwrap_or(false)
        || global.map(|o| o.http2_origin).unwrap_or(false);
    (tls, settings)
}

#[derive(Deserialize)]
struct RuleJson {
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    service: String,
    #[serde(default, rename = "originRequest")]
    origin_request: Option<OriginRequestJson>,
}

#[derive(Deserialize)]
struct RemoteJson {
    #[serde(default)]
    ingress: Vec<RuleJson>,
    #[serde(default, rename = "originRequest")]
    origin_request: Option<OriginRequestJson>,
}

fn default_rules() -> Vec<Rule> {
    vec![Rule {
        hostname: String::new(),
        path: None,
        service: Service::Status(503),
        host_header: None,
        settings: OriginSettings::default(),
    }]
}

fn parse_service(s: &str, tls: OriginTls) -> Result<Service> {
    if let Some(code) = s.strip_prefix("http_status:") {
        let code: u16 = code.trim().parse().map_err(|_| anyhow!("非法的 HTTP 状态码: {}", code))?;
        if !(100..=999).contains(&code) {
            bail!("非法的 HTTP 状态码: {}", code);
        }
        return Ok(Service::Status(code));
    }
    if s.starts_with("http://") || s.starts_with("https://") {
        let uri: http::Uri = s.parse().map_err(|e| anyhow!("非法的 service URL {}: {}", s, e))?;
        let host = uri
            .host()
            .ok_or_else(|| anyhow!("service URL 缺少主机: {}", s))?
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        let https = s.starts_with("https://");
        let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
        return Ok(Service::Http {
            host,
            port,
            tls: https.then_some(tls),
        });
    }
    // 官方 newUnixSocketService：unix:/path/to/socket（也兼容 unix:///path 形式）。
    if let Some(path) = s.strip_prefix("unix:") {
        let path = path.strip_prefix("//").unwrap_or(path);
        if path.is_empty() {
            bail!("unix socket service 缺少路径: {s}");
        }
        return Ok(Service::Unix { path: path.to_string() });
    }
    // 官方 newTCPOverWSService：非 HTTP scheme 一律是本地 TCP over WebSocket。
    let default_port = match s.split_once("://") {
        Some(("ssh", _)) => Some(22),
        Some(("rdp", _)) => Some(3389),
        Some(("smb", _)) => Some(445),
        Some(("tcp", _)) => Some(7864), // 官方注释：随机取的一个端口
        _ => None,
    };
    if let Some(default_port) = default_port {
        let uri: http::Uri = s.parse().map_err(|e| anyhow!("非法的 service URL {}: {}", s, e))?;
        let host = uri
            .host()
            .ok_or_else(|| anyhow!("service URL 缺少主机: {}", s))?
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        let port = uri.port_u16().unwrap_or(default_port);
        return Ok(Service::Tcp { host, port });
    }
    Ok(Service::Unsupported(s.to_string()))
}

fn parse_rules(raw: &[u8]) -> Result<Vec<Rule>> {
    let remote: RemoteJson = serde_json::from_slice(raw).map_err(|e| anyhow!("配置不是合法 JSON: {}", e))?;
    let global_host = remote.origin_request.as_ref().and_then(|o| o.http_host_header.clone()).filter(|h| !h.is_empty());
    let mut rules = Vec::with_capacity(remote.ingress.len());    for r in remote.ingress {
        let path = match r.path.as_deref() {
            Some(p) if !p.is_empty() => {
                Some(Regex::new(p).map_err(|e| anyhow!("非法的 path 正则 {}: {}", p, e))?)
            }
            _ => None,
        };
        let host_header = r
            .origin_request
            .as_ref()
            .and_then(|o| o.http_host_header.clone())
            .filter(|h| !h.is_empty())
            .or_else(|| global_host.clone());
        let (tls, settings) = merged_request_config(r.origin_request.as_ref(), remote.origin_request.as_ref());
        rules.push(Rule {
            hostname: r.hostname.unwrap_or_default().to_ascii_lowercase(),
            path,
            service: parse_service(&r.service, tls)?,
            host_header,
            settings,
        });
    }
    Ok(rules)
}

/// 去掉 Host 里的端口并转小写（支持 `[::1]:80` 形式）。
fn normalize_host(host: &str) -> String {
    let h = host.trim();
    let h = if let Some(rest) = h.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else if let Some((name, port)) = h.rsplit_once(':') {
        if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && !name.contains(':') {
            name
        } else {
            h
        }
    } else {
        h
    };
    h.to_ascii_lowercase()
}

impl ConfigStore {
    /// 初始状态：没有任何配置，所有请求 503，直到 edge 推送远程配置。
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(State {
                version: -1,
                rules: Arc::new(default_rules()),
            }),
        }
    }

    /// 应用 edge 推送的配置。返回 (当前已应用版本, 错误信息)。
    /// 版本不高于当前版本时忽略；解析失败时保留旧配置并返回错误（与官方一致）。
    pub fn update(&self, version: i32, raw: &[u8]) -> (i32, Option<String>) {
        let mut state = self.inner.write().expect("config lock poisoned");
        if state.version >= version {
            return (state.version, None);
        }
        match parse_rules(raw) {
            Ok(mut rules) => {
                if rules.is_empty() {
                    rules = default_rules();
                }
                for r in &rules {
                    if let Service::Unsupported(s) = &r.service {
                        warn!(service = %s, hostname = %r.hostname, "该 ingress service 不受支持（仅支持 http(s)/http_status/tcp/ssh/rdp/smb/unix），匹配时将返回 502");
                    }
                }
                info!(version, rules = rules.len(), "已应用远程配置");
                state.version = version;
                state.rules = Arc::new(rules);
                (version, None)
            }
            Err(e) => {
                let msg = format!("{:#}", e);
                warn!(version, error = %msg, "远程配置应用失败，保留旧配置");
                (state.version, Some(msg))
            }
        }
    }

    /// 按顺序找第一条匹配规则；都不匹配则用最后一条（官方语义）。
    pub fn resolve(&self, host: &str, path_and_query: &str) -> Target {
        let host = normalize_host(host);
        let path = path_and_query.split('?').next().unwrap_or("/");
        let rules = self.inner.read().expect("config lock poisoned").rules.clone();
        let rule = rules
            .iter()
            .find(|r| r.matches(&host, path))
            .or_else(|| rules.last())
            .expect("rules never empty");
        Target {
            service: rule.service.clone(),
            host_header: rule.host_header.clone(),
            settings: rule.settings.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CFG: &str = r#"{
      "ingress": [
        {"hostname":"api.example.com","path":"^/v1/","service":"http://localhost:3000"},
        {"hostname":"*.example.com","service":"http://127.0.0.1:8080","originRequest":{"httpHostHeader":"internal"}},
        {"service":"http_status:404"}
      ],
      "warp-routing": {"enabled": false}
    }"#;

    #[test]
    fn first_match_wins_and_fallback() {
        let s = ConfigStore::new();
        assert_eq!(s.resolve("a.test", "/").service, Service::Status(503));
        assert_eq!(s.update(1, CFG.as_bytes()), (1, None));
        assert_eq!(
            s.resolve("API.example.com:443", "/v1/x?y=1").service,
            Service::Http { host: "localhost".into(), port: 3000, tls: None }
        );
        let t = s.resolve("api.example.com", "/other");
        assert_eq!(
            t.service,
            Service::Http { host: "127.0.0.1".into(), port: 8080, tls: None }
        );
        assert_eq!(t.host_header.as_deref(), Some("internal"));
        assert_eq!(s.resolve("other.org", "/").service, Service::Status(404));
    }

    #[test]
    fn https_and_tcp_services() {
        let s = ConfigStore::new();
        let cfg = r#"{
          "ingress": [
            {"hostname":"a.example.com","service":"https://127.0.0.1:8443",
             "originRequest":{"noTLSVerify":true,"originServerName":"internal.local"}},
            {"hostname":"ssh.example.com","service":"ssh://192.168.1.5"},
            {"hostname":"tcp.example.com","service":"tcp://10.0.0.2:9000"},
            {"service":"http_status:404"}
          ]
        }"#;
        assert_eq!(s.update(1, cfg.as_bytes()), (1, None));
        assert_eq!(
            s.resolve("a.example.com", "/").service,
            Service::Http {
                host: "127.0.0.1".into(),
                port: 8443,
                tls: Some(OriginTls {
                    server_name: Some("internal.local".into()),
                    no_verify: true,
                    ca_pool: None,
                }),
            }
        );
        assert_eq!(
            s.resolve("ssh.example.com", "/").service,
            Service::Tcp { host: "192.168.1.5".into(), port: 22 }
        );
        assert_eq!(
            s.resolve("tcp.example.com", "/").service,
            Service::Tcp { host: "10.0.0.2".into(), port: 9000 }
        );
    }

    #[test]
    fn stale_or_bad_config_keeps_old() {
        let s = ConfigStore::new();
        s.update(5, CFG.as_bytes());
        assert_eq!(s.update(5, b"{}"), (5, None));
        let (v, err) = s.update(6, b"not json");
        assert_eq!(v, 5);
        assert!(err.is_some());
        assert_eq!(s.resolve("other.org", "/").service, Service::Status(404));
    }

    #[test]
    fn wildcard_matches_only_one_level() {
        let s = ConfigStore::new();
        let cfg = r#"{
          "ingress": [
            {"hostname":"*.example.com","service":"http://127.0.0.1:8080"},
            {"service":"http_status:404"}
          ]
        }"#;
        s.update(1, cfg.as_bytes()).1.unwrap_or_default();
        // 一级子域命中
        assert_eq!(
            s.resolve("a.example.com", "/").service,
            Service::Http { host: "127.0.0.1".into(), port: 8080, tls: None }
        );
        // 多级子域不命中（官方只匹配一级），落到兜底规则
        assert_eq!(s.resolve("a.b.example.com", "/").service, Service::Status(404));
        // 域名本身不命中
        assert_eq!(s.resolve("example.com", "/").service, Service::Status(404));
        // 大小写与端口均不影响匹配
        assert_eq!(
            s.resolve("Sub.EXAMPLE.com:8443", "/").service,
            Service::Http { host: "127.0.0.1".into(), port: 8080, tls: None }
        );
    }

    #[test]
    fn unix_service_and_origin_settings() {
        let s = ConfigStore::new();
        let cfg = r#"{
          "ingress": [
            {"hostname":"u.example.com","service":"unix:///tmp/app.sock",
             "originRequest":{"connectTimeout":"5s","tcpKeepAlive":"15s","disableChunkedEncoding":true}},
            {"service":"http_status:404"}
          ]
        }"#;
        s.update(1, cfg.as_bytes()).1.unwrap_or_default();
        let t = s.resolve("u.example.com", "/");
        match &t.service {
            Service::Unix { path } => assert_eq!(path, "/tmp/app.sock"),
            other => panic!("期望 Unix service，实际 {other:?}"),
        }
        assert_eq!(t.settings.connect_timeout, Duration::from_secs(5));
        assert_eq!(t.settings.tcp_keep_alive, Duration::from_secs(15));
        assert!(t.settings.disable_chunked_encoding);
        // 默认参数来自官方 ingress.RequestConfig 默认值
        let t2 = s.resolve("other.org", "/");
        assert_eq!(t2.settings.connect_timeout, Duration::from_secs(30));
        assert_eq!(t2.settings.tls_timeout, Duration::from_secs(10));
        assert_eq!(t2.settings.tcp_keep_alive, Duration::from_secs(30));
        assert!(!t2.settings.disable_chunked_encoding);
    }

    #[test]
    fn parse_go_durations() {
        assert_eq!(parse_go_duration("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_go_duration("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_go_duration("1m").unwrap(), Duration::from_secs(60));
        assert_eq!(parse_go_duration("1m30s").unwrap(), Duration::from_secs(90));
        assert!(parse_go_duration("abc").is_err());
        assert!(parse_go_duration("").is_err());
    }
}
