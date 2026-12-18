# argo-rs

A lightweight Cloudflare Tunnel client rewritten in Rust, based on the official `cloudflared` source code (v2026.11.1). Its objectives include: **connecting to the Cloudflare edge using an official token, completing registration, maintaining the connection, and performing a graceful deregistration.** It supports ingress routing pushed remotely from the edge, handles HTTP(HTTPS), WebSocket, and local TCP (SSH/RDP/SMB) forwarding, and implements a dual-transport mechanism—prioritizing **QUIC** with an **HTTP/2** fallback (default behavior, equivalent to `--protocol auto`).

> Note: The "verified" records mentioned below pertain to an earlier version that utilized single-connection and local routing configuration files. Support for multi-connection (High Availability) and remote routing configuration is planned for future updates.
> While the rule-matching logic in `config.rs` has been covered by unit tests, other components require live integration testing using a valid token. ## Verified (Legacy version, tested successfully using a real token)

```
Token parsed successfully: tunnel_id=97425bba-... account_tag=0de1bc7f...
Edge address discovery complete: count=40
Connecting to Cloudflare edge (QUIC): edge=198.41.192.107:7844
Tunnel registered successfully: location=lax08 connection_id=32987a1e...
Ctrl-C received; unregistering tunnel connection
Unregistration request sent; edge has disconnected
```

- Cap'n Proto RPC is fully interoperable with the official edge (bootstrap → `registerConnection` → `unregisterConnection`).
- QUIC transport, SRV-based edge discovery, and TLS (including the embedded Cloudflare root certificate) are all functioning correctly.
- Configuration via web interface (GET/POST requests, persistence to disk, and hot-reloading) has been verified.

### End-to-End Data Plane Test (Using a real public domain)

Domain `test.evec.us.ci` is bound to a local test service running at `127.0.0.1:8080`, with `routes.json` configured as:
`test.evec.us.ci → 8080`. When the tunnel is inactive, the domain returns `530 / error 1033` (the standard "Tunnel Offline" response).
After launching `argo-rs`:

```
$ curl http://test.evec.us.ci/api/users?id=42
ARGO_RS_E2E_OK path=/api/users?id=42 host=test.evec.us.ci   [HTTP 200]
```

Requests to the root path, paths with query parameters, and multi-level paths all return `200 OK`, with the `Host` header and request path correctly passed through. Reverse RPC streams (such as `updateLocalConfiguration`, signature `52 BB 82 5C DB 65`)—which the edge may occasionally initiate—are identified and silently closed, without generating any error logs.

### WebSocket Implementation & Testing (Verified)

Upon identifying `ConnectionType::Websocket`, the system establishes a dedicated path involving an upgrade handshake followed by bidirectional transparent data forwarding. For the `Upgrade` request sent to the origin, headers are deduplicated (since the edge already forwards `Sec-WebSocket-Key`, `Version`, `Upgrade`, and `Connection` headers, they must not be appended again). The system reads the `101 Switching Protocols` response headers from the origin (without performing a full `read_to_end`), relays the `HttpStatus=101` response back, and then uses `tokio-util::compat` to bridge the QUIC stream's futures-based halves into the `tokio` runtime, enabling bidirectional data copying with the origin's TCP connection.

Testing was conducted using a local `websockets` echo service, accessed via a public domain name:

```
$ python3 tests_ws_client.py ws://test.evec.us.ci/ws-test
sent=hello-0 recv=ECHO: hello-0
sent=hello-1 recv=ECHO: hello-1
sent=hello-2 recv=ECHO: hello-2
WS_E2E_OK

$ python3 tests_ws_stress.py ws://test.evec.us.ci/ws-stress   # 4KB frames + 20 consecutive frames
WS_STRESS_OK
```

The scripts `tests_origin.py` (a single-port `aiohttp` server supporting both HTTP and WebSocket) along with `tests_ws_client.py` and `tests_ws_stress.py` have been retained for regression testing. ### HTTP/2 Fallback: Field-Tested (Verified)

H2 functions as a data plane entirely distinct from QUIC. In this setup, the edge acts as an HTTP/2 client, treating each tunnel connection as an individual H2 request directed to the local process (which serves as an H2 server). The `cf-cloudflared-proxy-connection-upgrade` header is used to distinguish between control streams, WebSockets, and standard HTTP traffic. HTTP/1 headers are serialized into the `cf-cloudflared-request-headers` header (with the corresponding response headers placed in `cf-cloudflared-response-headers`)—formatted as a Base64-encoded (RawStd) string of `key:value;` pairs. The same Cap'n Proto-based RPC registration protocol runs over the control stream. All three protocol modes have been verified using a real token and a public domain name:

```
# 1) Forced HTTP/2: Registration successful; HTTP/WS data plane functioning correctly
$ argo-rs --token '<token>' --protocol http2
Tunnel registered successfully (HTTP/2) location=lax11 connection_id=28581ec8...
$ curl http://test.evec.us.ci/api/users?id=42
ARGO_RS_E2E_OK path=/api/users?id=42 host=test.evec.us.ci   [HTTP 200]
$ python3 tests_ws_client.py ws://test.evec.us.ci/ws-test
WS_E2E_OK
$ python3 tests_ws_stress.py ws://test.evec.us.ci/ws-stress
WS_STRESS_OK

# 2) Default ('auto'): Prioritizes QUIC when available; no fallback
$ argo-rs --token '<token>'
Tunnel registered successfully location=lax05 ...        # QUIC, no fallback logs

# 3) 'auto' with UDP/7844 blocked (via iptables DROP): QUIC handshake times out (5s) across two edge nodes, triggering a fallback to HTTP/2
QUIC connection failed; falling back to HTTP/2 (TCP 7844)
Tunnel registered successfully (HTTP/2) location=lax09 ...
$ curl http://test.evec.us.ci/fallback-check
ARGO_RS_E2E_OK path=/fallback-check ...   # Data plane functional after fallback
```

In all three modes, pressing Ctrl-C triggers a graceful deregistration, immediately resulting in a `530` error (Tunnel offline) when accessed via the public domain. ## Build

```bash
# Requires the capnproto compiler (used by build.rs to compile .capnp files into Rust)
#   apt-get install -y capnproto
cargo build --release
```

Dependencies are fetched directly from crates.io. In environments with restricted network access, the `capnp-rpc` dependency chain has been configured to use the `ring` cryptographic backend (avoiding the inclusion of the very large `aws-lc-sys` crate).

## Run

```bash
./argo-rs --token '<official tunnel token>'
```

In "token mode," only the token is required. **Routing is configured via the Cloudflare dashboard** (Zero Trust → Networks → Tunnels → [Your Tunnel] → Public Hostname).
Once changes are made, the Cloudflare edge will automatically push the updates to this process; no local configuration files or local web-based configuration interfaces are needed.

### Three Operating Modes

1. **Token Mode** (described above): Routing is configured in the dashboard and pushed down from the Cloudflare edge. 2. **Local Configuration File Mode** (officially referred to as "locally-managed tunnel"; compatible with the official `config.yml` and `<TunnelID>.json` files):

```bash
argo-rs --config ./config.yml                 # Or omit --config to automatically search locations like ~/.cloudflared, /etc/cloudflared, etc.
argo-rs --config ./config.yml --credentials-file ./<TunnelID>.json
```

```yaml
tunnel: 00000000-0000-0000-0000-000000000001
credentials-file: /etc/cloudflared/00000000-0000-0000-0000-000000000001.json
protocol: auto            # Also supports: region, ha-connections, grace-period, metrics, loglevel, logfile
originRequest: { connectTimeout: 10s }
ingress:
- hostname: app.example.com
service: http://localhost:8080
- hostname: ssh.example.com
service: ssh://localhost:22
- service: http_status:404   # The final entry must be a catch-all
```

Validation rules follow the official standard: the last entry must be a catch-all, while no other entries may be; hostnames must not include ports, and the `*` wildcard is only permitted at the beginning.
Command-line arguments take precedence over the configuration file. If no `ingress` is defined in the configuration, the `--url` flag can serve as a fallback; if neither is provided, the system will return a 503 error. 
The `tunnel` field only supports UUIDs (lookup by name is not supported). Local ingress configurations are loaded as "version 0"; if the tunnel is actually managed remotely via the Cloudflare dashboard, any configuration pushed from the edge will override the local settings. 3. **Quick Tunnel** (no account required): `argo-rs --url http://localhost:8080`. This requests a temporary domain from `--quick-service` (default: `https://api.trycloudflare.com`) and displays it. It is limited to a single connection with no availability guarantees; do not use in production environments.
The official `--allowed-mail` protected mode is not supported.

Selection logic: If a token is provided → Token mode; otherwise, if a `tunnel` or `credentials-file` is specified in the configuration file (or via the `--credentials-file` flag) → Local configuration mode; otherwise, if `--url` is provided → Quick Tunnel mode.

| Parameter | Description |
|---|---|
| `--token` / `--token-file` | Official tunnel token (use one of the two) (Token mode) |
| `--config` / `--credentials-file` | Local configuration mode: uses an official `config.yml` and credentials JSON file |
| `--url` / `--q` | Quick Tunnel mode |
