# argo-rs

参考官方 `cloudflared` 源码（2026.11.1）用 Rust 重写的精简版 Cloudflare Tunnel 客户端。目标：**用官方 token 连上 Cloudflare edge、完成注册、保持连接、优雅注销**，由 edge 远程下发 ingress 路由，支持 HTTP(HTTPS) / WebSocket / 本地 TCP（ssh/rdp/smb）转发，并实现 **QUIC 优先、HTTP/2 回退** 的双传输（`--protocol auto`，默认）。

> 注意：下面的“已验证”记录来自单连接 + 本地路由文件的旧版本。多连接（HA）与远程路由配置为后续改动，
> 其中 `config.rs` 的规则匹配有单元测试，其余需要真实 token 联调。

## 已验证（旧版本，用真实 token 实测通过）

```
token 解析成功 tunnel_id=97425bba-... account_tag=0de1bc7f...
edge 地址发现完成 count=40
连接 Cloudflare edge (QUIC) edge=198.41.192.107:7844
隧道注册成功 location=lax08 connection_id=32987a1e...
收到 Ctrl-C，正在注销隧道连接
注销请求已送达，edge 随即断开连接
```

- Cap'n Proto RPC 与官方 edge 完全互通（bootstrap → `registerConnection` → `unregisterConnection`）
- QUIC 传输、SRV edge 发现、TLS（含内置 Cloudflare 根证书）均正常
- 配置网页 GET/POST/落盘/热更新验证通过

### 端到端数据面实测（真实公网域名）

绑定域名 `test.evec.us.ci`，本地 `127.0.0.1:8080` 起测试服务，`routes.json` 配
`test.evec.us.ci → 8080`。隧道未启动时域名返回 `530 / error 1033`（经典 Tunnel 离线）；
启动 argo-rs 后：

```
$ curl http://test.evec.us.ci/api/users?id=42
ARGO_RS_E2E_OK path=/api/users?id=42 host=test.evec.us.ci   [HTTP 200]
```

根路径、带 query、多级路径多次请求均 200，Host 头与路径正确透传。edge 偶尔主动发来的
反向 RPC 流（如 `updateLocalConfiguration`，签名 `52 BB 82 5C DB 65`）会被识别并安静关闭，
不产生错误日志。

### WebSocket 实测（已通过）

识别 `ConnectionType::Websocket`，走独立的升级+双向透传链路：发给 origin 的 Upgrade 请求
按头名去重（edge 已透传 `Sec-WebSocket-Key/Version/Upgrade/Connection`，不可重复追加），
读取 origin 的 101 响应头（**不** `read_to_end`），回写 `HttpStatus=101`，随后用
`tokio-util::compat` 把 QUIC 流的 futures 半边桥接到 tokio，与 origin TCP 双向 `copy`。

本地起 `websockets` echo 服务，经公网域名实测：

```
$ python3 tests_ws_client.py ws://test.evec.us.ci/ws-test
sent=hello-0 recv=ECHO: hello-0
sent=hello-1 recv=ECHO: hello-1
sent=hello-2 recv=ECHO: hello-2
WS_E2E_OK

$ python3 tests_ws_stress.py ws://test.evec.us.ci/ws-stress   # 4KB 帧 + 连续 20 帧
WS_STRESS_OK
```

`tests_origin.py`（单端口 aiohttp HTTP+WS origin）+ `tests_ws_client.py` / `tests_ws_stress.py` 为实测脚本，可留作回归测试。

### HTTP/2 fallback 实测（已通过）

H2 是与 QUIC 完全不同的数据面：edge 作为 HTTP/2 客户端，把每条隧道连接作为一次
H2 请求发到本进程（本进程为 H2 server），用 `cf-cloudflared-proxy-connection-upgrade`
头区分 control-stream / websocket / HTTP；HTTP/1 头被序列化进
`cf-cloudflared-request-headers`（响应为 `cf-cloudflared-response-headers`，base64 RawStd
的 `key:value;` 串）。控制流上跑同一套 Cap'n Proto 注册 RPC。

三种协议模式均用真实 token + 公网域名实测通过：

```
# 1) 强制 HTTP2：注册成功，HTTP/WS 数据面正常
$ argo-rs --token '<token>' --protocol http2
隧道注册成功 (HTTP/2) location=lax11 connection_id=28581ec8...
$ curl http://test.evec.us.ci/api/users?id=42
ARGO_RS_E2E_OK path=/api/users?id=42 host=test.evec.us.ci   [HTTP 200]
$ python3 tests_ws_client.py ws://test.evec.us.ci/ws-test
WS_E2E_OK
$ python3 tests_ws_stress.py ws://test.evec.us.ci/ws-stress
WS_STRESS_OK

# 2) auto 默认：QUIC 可用时优先 QUIC，不回退
$ argo-rs --token '<token>'
隧道注册成功 location=lax05 ...        # QUIC，无回退日志

# 3) auto + 阻断 UDP/7844（iptables DROP）：QUIC 握手 5s 超时 × 2 edge 后回退 H2
QUIC 连接失败，回退到 HTTP/2 (TCP 7844)
隧道注册成功 (HTTP/2) location=lax09 ...
$ curl http://test.evec.us.ci/fallback-check
ARGO_RS_E2E_OK path=/fallback-check ...   # 回退后数据面正常
```

三个模式下 Ctrl-C 均能优雅注销，公网随即回到 `530`（Tunnel 离线）。

## 构建

```bash
# 需要 capnproto 编译器（build.rs 用它把 .capnp 编译成 Rust）
#   apt-get install -y capnproto
cargo build --release
```

依赖直连 crates.io。若网络受限，`capnp-rpc` 依赖链已切到 `ring` 加密后端（避开体积巨大的 `aws-lc-sys`）。

## 运行

```bash
./argo-rs --token '<官方 tunnel token>'
```

token 模式只需要 token。**路由在 Cloudflare 控制台里配置**（Zero Trust → Networks → Tunnels → 你的隧道 → Public Hostname），
改完 edge 会自动推送给本进程，无需本地配置文件，也没有本地配置网页。

### 三种运行模式

1. **token 模式**（上面）：路由在控制台配置，由 edge 下发。
2. **本地配置文件模式**（官方 locally-managed tunnel，兼容官方 `config.yml` 与 `<TunnelID>.json`）：

   ```bash
   argo-rs --config ./config.yml                 # 或省略 --config，自动查找 ~/.cloudflared、/etc/cloudflared 等
   argo-rs --config ./config.yml --credentials-file ./<TunnelID>.json
   ```

   ```yaml
   tunnel: 00000000-0000-0000-0000-000000000001
   credentials-file: /etc/cloudflared/00000000-0000-0000-0000-000000000001.json
   protocol: auto            # 另支持 region / ha-connections / grace-period / metrics / loglevel / logfile
   originRequest: { connectTimeout: 10s }
   ingress:
     - hostname: app.example.com
       service: http://localhost:8080
     - hostname: ssh.example.com
       service: ssh://localhost:22
     - service: http_status:404   # 最后一条必须是 catch-all
   ```

   校验规则同官方：最后一条必须是 catch-all，其余不得是；hostname 不含端口，`*` 只能在开头。
   命令行参数优先于配置文件。配置里没有 `ingress` 时可用 `--url` 兜底；两者都没有则返回 503。
   `tunnel` 只支持 UUID（不支持按名称查找）。本地 ingress 以版本 0 载入，若隧道实为控制台远程托管，edge 推送的配置会覆盖它。
3. **Quick Tunnel**（无需账号）：`argo-rs --url http://localhost:8080`，向 `--quick-service`
   （默认 `https://api.trycloudflare.com`）申请临时域名并打印；固定 1 条连接，无可用性保证，勿用于生产。
   不支持官方的 `--allowed-mail` 受保护模式。

选择规则：给了 token → token 模式；否则配置文件里有 `tunnel`/`credentials-file`（或给了 `--credentials-file`）→ 本地配置模式；否则有 `--url` → Quick Tunnel。

| 参数 | 说明 |
|---|---|
| `--token` / `--token-file` | 官方 tunnel token，二选一（token 模式） |
| `--config` / `--credentials-file` | 本地配置文件模式：官方 config.yml 与凭据 JSON |
| `--url` / `--quick-service` | Quick Tunnel 回源地址 / 申请服务地址 |
| `--ha-connections <1-8>` | 到 edge 的并行连接数，默认 4（与官方一致） |
| `--protocol <auto\|quic\|http2>` | 默认 `auto`：QUIC 优先，注册前连续失败 2 次后全部连接回退 HTTP/2 |
| `--region` | 指定 edge 区域（默认查全局 SRV） |
| `--edge host:port` | 手动指定 edge，跳过 SRV 发现（调试用） |

### 多连接（HA）

- 默认 4 条连接，各带独立 `connIndex`（0–3），分散到 SRV 返回的两个 region、不同 IP。
- 启动流程对齐官方：先只起 0 号连接，注册成功后再按 1 秒间隔起其余连接，并沿用 0 号实际成功的协议（QUIC/H2）；0 号被 edge 明确拒绝且不可重试（如 token 无效）则直接退出，不再起其余连接。请求的连接数超过可用 edge 地址数时自动封顶。
- 某条断开后只重连自己（指数退避 1s→60s，带抖动），不影响其它连接。
- Ctrl-C / SIGTERM：对所有连接并行注销后退出（最多等 10 秒）。

### 远程路由配置

- 支持 service：`http://host[:port]`、`https://host[:port]`（含 `originServerName` / `noTLSVerify` / `caPool`）、`http_status:NNN`、`tcp://` / `ssh://` / `rdp://` / `smb://`（本地 TCP over WebSocket，默认端口 7864/22/3389/445）；支持 `hostname`（含 `*.example.com`）、`path`（正则）、`originRequest.httpHostHeader`。
- 规则按顺序取第一条匹配，都不匹配用最后一条；未收到任何配置前统一返回 503（与官方一致）。
- 其它 service（`unix:`、`socks-proxy` 等）不支持：匹配到时返回 502 并在日志里提示。HTTPS 源站不支持 `http2Origin`（源站请求为手写 HTTP/1.1），带此配置时按 HTTP/1.1 处理。
- 源站连接使用 keep-alive 连接池（每主机空闲 100 条、90s 超时，对齐官方默认）；HTTP 响应按 Content-Length / chunked / EOF 分帧流式回传，内存不随响应大小增长；连接或读响应头失败返回 502。
- 版本号不高于当前版本的推送会被忽略；配置非法时保留旧配置并向 edge 回报错误。

## 模块结构

| 文件 | 职责 |
|---|---|
| `src/local.rs` | 本地 config.yml / 凭据文件解析与 ingress 校验、Quick Tunnel 申请（含极简 HTTPS 客户端） |
| `src/token.rs` | token base64+JSON 解码（字段 `a`/`s`/`t`/`e`） |
| `src/discovery.rs` | SRV `_v2-origintunneld._tcp.argotunnel.com` + A/AAAA 发现 edge |
| `src/tls.rs` | rustls 客户端配置：系统根 + 内置 Cloudflare Origin CA 根（QUIC 带 ALPN `argotunnel`，H2 不带） |
| `src/quic.rs` | QUIC 连接、控制流、主循环、优雅注销（5s 握手超时） |
| `src/h2.rs` | HTTP/2 传输：TCP+TLS+H2 server、control-stream 注册、HTTP/WS 数据面 |
| `src/h2io.rs` | h2 流 ↔ futures AsyncRead/Write 适配（含流控窗口管理） |
| `src/rpc.rs` | Cap'n Proto RPC：注册/注销；QUIC 上接收 `updateConfiguration`（复用官方 schema，QUIC/H2 共用） |
| `src/proxy.rs` | QUIC 数据流：6 字节签名 + `ConnectRequest` 解析 → HTTP(HTTPS)/WS/TCP 反代 |
| `src/origin.rs` | 源站 keep-alive 连接池（明文/TLS）+ HTTP 响应流式分帧转发 |
| `src/wsframe.rs` | 最小 WebSocket 帧编解码（TCP-over-WS 服务用：掩码帧解析、ping/pong、分片重组） |
| `src/config.rs` | 远程下发的 ingress 规则解析与匹配（含单元测试） |
| `src/supervisor.rs` | HA 多连接：每连接独立任务、退避重连、协议回退 |
| `src/schema/*.capnp` | 从官方源码原样复制的 proto 定义 |

## 已知限制 / 未实现

- 数据面为精简 HTTP/1.1 反代 + WebSocket 升级/双向透传 + TCP-over-WS 裸字节隧道（本地 TCP 侧终止 WS 帧），QUIC 与 HTTP/2 两条传输均已实测；未实现 UDP datagram（WARP routing）、unix socket、socks-proxy
- HTTP/HTTPS 的 WebSocket 透传为逐字节 copy，不做帧解析/压缩扩展（permessage-deflate 由 origin 自行协商）；只有 `tcp://` 等本地 TCP 服务会在 cloudflared 侧解析 WS 帧
- 未实现自动更新；HTTP/2 传输带应用层 PING 保活（20s 间隔，10s 无响应判死重连）
- H2 数据面按官方头序列化规则处理；`auto` 模式 QUIC 只试前 2 个 edge 以保证回退及时（强制 `--protocol quic` 才遍历全部）
- 注销时 edge 收到请求后立即断开控制流、不回正常 response：QUIC 下 capnp 报 `Disconnected`、H2 下报 `stream closed`，本实现均识别为「注销已接受」
