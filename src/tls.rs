use anyhow::{Context, Result};
use rustls::RootCertStore;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
#[cfg(feature = "native-certs")]
use tracing::warn;

/// 官方 tlsconfig.CreateTunnelConfig 的做法：系统根 + 内置 Cloudflare Origin CA 根。
///
/// 系统根来自 `rustls-native-certs`（对齐 Go `x509.SystemCertPool`）：这样在企业/代理
/// 环境里由系统信任的自定义 CA（如 MITM 代理证书）签发的 `api.trycloudflare.com`
/// 证书也能通过校验；同时保留 webpki 内置根与内置 CF 根作为兜底（系统无证书的精简
/// 环境下依然可用）。
///
/// 根证书池全进程只构建一次，ClientConfig 按 ALPN 缓存，重连时不再重读系统证书库。
/// ALPN 配置缓存：key 为 ALPN 协议列表，value 为共享的 ClientConfig。
type AlpnConfigCache = Mutex<HashMap<Vec<Vec<u8>>, Arc<rustls::ClientConfig>>>;

pub fn build_client_config(alpn: Vec<Vec<u8>>) -> Result<Arc<rustls::ClientConfig>> {
    static CACHE: OnceLock<AlpnConfigCache> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(c) = cache.lock().unwrap().get(&alpn) {
        return Ok(c.clone());
    }

    let roots = root_store()?.clone();
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.clone();
    let config = Arc::new(config);
    cache.lock().unwrap().insert(alpn, config.clone());
    Ok(config)
}

fn root_store() -> Result<&'static RootCertStore> {
    static ROOTS: OnceLock<RootCertStore> = OnceLock::new();
    if let Some(r) = ROOTS.get() {
        return Ok(r);
    }
    let roots = load_roots()?;
    Ok(ROOTS.get_or_init(|| roots))
}

fn load_roots() -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();

    // 1) 系统原生根证书（macOS Keychain / Windows 证书存储 / Linux ca-certificates /
    //    Android /system/etc/security/cacerts）。Linux 上还会读 SSL_CERT_FILE / SSL_CERT_DIR。
    //    部分证书解析失败不影响整体；整体为空时回退到内置根。
    #[cfg(feature = "native-certs")]
    {
        let native = rustls_native_certs::load_native_certs();
        let mut added = 0usize;
        for cert in native.certs {
            if roots.add(cert).is_ok() {
                added += 1;
            }
        }
        if !native.errors.is_empty() {
            warn!(count = native.errors.len(), "部分系统根证书加载失败");
        }
        if added == 0 {
            warn!("未能加载任何系统根证书，回退到内置根证书（企业/代理自签 CA 将不被信任）");
        } else {
            tracing::debug!(count = added, "已加载系统根证书");
        }
    }

    // 2) webpki 内置公共根。
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    // 3) 内置 Cloudflare Origin CA 根（QUIC/H2 边缘 TLS）。
    let mut cursor = std::io::Cursor::new(include_bytes!("cf_roots.pem"));
    for cert in rustls_pemfile::certs(&mut cursor) {
        let cert = cert.context("解析内置 Cloudflare 根证书失败")?;
        // 与系统/内置根重复的证书 add 会报 DuplicateCert，忽略。
        let _ = roots.add(cert);
    }
    Ok(roots)
}
