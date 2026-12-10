use anyhow::{Context, Result};
use rustls::RootCertStore;
use std::sync::Arc;
use tracing::warn;

/// 官方 tlsconfig.CreateTunnelConfig 的做法：系统根 + 内置 Cloudflare Origin CA 根。
///
/// 系统根来自 `rustls-native-certs`（对齐 Go `x509.SystemCertPool`）：这样在企业/代理
/// 环境里由系统信任的自定义 CA（如 MITM 代理证书）签发的 `api.trycloudflare.com`
/// 证书也能通过校验；同时保留 webpki 内置根与内置 CF 根作为兜底。
pub fn build_client_config(alpn: Vec<Vec<u8>>) -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = RootCertStore::empty();

    // 1) 系统原生根证书（macOS Keychain / Windows 证书存储 / Linux ca-certificates）。
    //    load_native_certs 在 Linux 上会读 SSL_CERT_FILE / SSL_CERT_DIR 环境变量。
    //    0.8.x 返回 CertificateResult { certs, errors }：部分证书解析失败不影响整体。
    let native = rustls_native_certs::load_native_certs();
    let mut added = 0usize;
    for cert in native.certs {
        if roots.add(cert).is_ok() {
            added += 1;
        }
    }
    tracing::debug!(count = added, "已加载系统根证书");
    if !native.errors.is_empty() {
        warn!(count = native.errors.len(), "部分系统根证书加载失败");
    }

    // 2) webpki 内置公共根（系统根不可用时的兜底）。
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    // 3) 内置 Cloudflare Origin CA 根（QUIC/H2 边缘 TLS）。
    let mut cursor = std::io::Cursor::new(include_bytes!("cf_roots.pem"));
    for cert in rustls_pemfile::certs(&mut cursor) {
        let cert = cert.context("解析内置 Cloudflare 根证书失败")?;
        // 与系统/内置根重复的证书 add 会报 DuplicateCert，忽略。
        let _ = roots.add(cert);
    }

    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn;
    Ok(Arc::new(config))
}
