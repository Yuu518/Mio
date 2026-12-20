# Mio 配置参考

从 `xboard.yaml`、`local.yaml` 或 `dns.yaml` 选择一个起点。示例均放在仓库的 `configs/` 目录。[完整示例](../configs/full.yaml) 展示各分组如何组合，默认启用一个 XBoard 机器、一个本地 VLESS 入站和 DNS 监听。使用前准备 `secrets/`、`tls/` 和 `rules/blocked.txt`，将面板 URL、机器编号和出口绑定地址换成实际值。

只接受一个 YAML 文档。没有顶层 `version`，不识别旧字段或别名。布尔值用 `true` 和 `false`，时长用 `5s`、`2m`、`24h` 等形式，容量用非负整数加 `KiB`、`MiB` 或 `GiB`。看起来像数字的令牌、短 ID 和时区偏移请加引号。至少启用一个本地入站、面板或 DNS 监听。

运行 `mio check -D /opt/mio -c config.yaml` 校验。相对路径以 `-D` 为基准，省略时按 YAML 所在目录解析，外部插件此时需绝对路径。`-state-dir` 只改变状态库的根目录。检查不会连接面板或监听端口。

## 生效方式

| 字段 | 生效方式 |
| --- | --- |
| `inbounds` | 本地用户、限速、证书和常规监听变更可热重载。同端口变更 QUIC 参数、XHTTP、mKCP 或插件可能需要重启 |
| `route.rules`、`route.rule-sets`、`route.final`、`route.concurrent-dial`、`outbounds` | 可热重载。新连接按更新后的路由选择出口 |
| `route.block-bittorrent` | 可热重载。对新建 TCP 连接和后续发出的 UDP 包生效 |
| `log.level` | 可热重载。其他日志设置需要重启 |
| `route.dial-timeout`、`timeouts`、`limits`、`state`、`dns`、`panels` | 重启后生效 |

核心每 2 秒检查配置和启用的本地凭据。解析、校验或准备失败时保留运行中的配置。先修复磁盘文件再重启。变更面板设置或令牌后，请在面板可用时完成一次同步，再验证离线恢复。

## 日志与状态

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `log.level`、`log.format` | `info`、`text` | 级别可选 `debug`、`info`、`warn`、`error`、`off`。格式可选 `text`、`json` |
| `log.output`、`log.time-zone` | `stderr`、`local` | 可选 `stdout` 或文件路径，时区支持 `"+0800"` 等偏移 |
| `log.rotation.max-size`、`interval` | `16MiB`、`24h` | 文件达到任一条件时轮转 |
| `log.rotation.max-backups`、`max-age`、`compress` | `14`、`336h`、`true` | 按数量和时间清理归档，默认压缩 |
| `state.path` | `state.db` | 流量账目、面板快照、证书、远程规则和可选 DNS 记录共用。Linux 模板指定 `data/state.db` |
| `state.traffic-checkpoint-interval` | `5s` | 汇总未落盘的流量增量 |
| `state.store-dns` | `false` | 可写布尔值或对象。对象内 `enabled` 默认关闭，`flush-interval` 默认 `5s`，`max-pending-bytes` 默认 `8MiB`。启用需要配置 DNS 上游和内存缓存 |

### 日志级别与示例

日志详细程度由 `log.level` 控制。默认值为 `info`，会保存用户 ID 和请求的域名或 IP 及端口。旧配置须删除 `log.access`。不接受 `trace`。需要避免保存这些访问记录时，在首次运行前设置以下内容。

```yaml
log:
  level: warn
```

下表按输出量从少到多排列，每一级都包含前面级别的事件。

| 值 | 新增内容 |
| --- | --- |
| `off` | 关闭运行日志。命令行配置检查和退出码仍有效 |
| `error` | 影响服务的监听、状态存储等错误 |
| `warn` | 面板同步异常、最终建连失败、队列丢弃汇总。省略访问用户、客户端和目标地址 |
| `info` | 启停、配置重载、面板变化、TCP 逻辑连接和新 UDP 目标的摘要。失败摘要增加用户和目标 |
| `debug` | 入站来源、认证、DNS 查询与缓存、各候选地址、路由、拨号和关闭统计 |

以下是分别配置 `error`、`warn` 和 `info` 时的输出节选。示例省略日期与时区，同一条失败在不同设置下仍为 `WARN`，运行时只写一条最终结果。

```text
09:29:01.012 ERROR [listener] start failed network=tcp listen=0.0.0.0:9443 reason=address_in_use
09:30:05.366 ERROR [state] checkpoint failed reason=disk_full
```

```text
09:31:00.011 WARN [XBoard] main-8 sync failed reason=http_503
09:31:01.062 WARN [123451] [TCP] main-2 failed (61ms) stage=dial reason=connection_refused attempts=2
```

```text
09:30:00.001 INFO [Mio] started in 128ms
09:30:00.125 INFO [XBoard] main-1 shadowsocks loaded 1250 users
09:31:01.062 WARN [123451] [TCP] main-2 user=42 --> api.example.com:443 match final using direct failed (61ms) stage=dial reason=connection_refused attempts=2
09:32:01.029 INFO [123456] [TCP] main-1 user=42 --> www.example.com:443 match final using direct (29ms)
09:32:02.001 INFO [123457] [TCP] main-2 user=42 --> blocked.example:443 match rule[0] reject (1ms)
09:32:03.004 INFO [123458] [UDP] main-1 user=37 --> 192.0.2.53:53 match final using direct (4ms) session=123450
```

`rule[0]` 对应 `route.rules[0]`，`panel[0]` 对应面板下发的第一条规则，`final` 对应 `route.final`。命中规则集时附加 `rule_set`。主动拒绝属于正常策略结果。UDP 在新目标通过路由复核后记录一次，复用不逐包记录。这一行表示本机已准备发送，不能证明对端已响应。每 5 秒内同节点、同阶段、同原因的连续连接或面板故障保留首条，并汇总其余次数。

下列 `debug` 节选显示同一条连接的两次串行拨号。首个地址拒绝连接，第二个成功，因此只出现一条 `INFO` 成功摘要。用户直接请求 IP 时跳过 DNS。Unix 套接字记录 `transport=unix`，没有可用来源时省略来源地址。

```text
09:32:01.000 DEBUG [123456] [inbound] main-1 shadowsocks connection from 192.0.2.8:51002
09:32:01.001 DEBUG [123456] [auth] authenticated user=42
09:32:01.002 DEBUG [123456] [TCP] destination www.example.com:443
09:32:01.003 DEBUG [123456] [DNS] result (0ms) cache=hit rcode=NOERROR answers=2 ips="[203.0.113.20 203.0.113.21]" ttl_s=46 domain=www.example.com type=A
09:32:01.003 DEBUG [123456] [route] 203.0.113.21 match final using direct
09:32:01.005 DEBUG [123456] [DNS] upstream (2ms) server=0 transport=https rcode=NOERROR answers=0 domain=www.example.com type=AAAA query=q92
09:32:01.010 DEBUG [123456] [dial] failed 203.0.113.20:443 (7ms) attempt=1 reason=connection_refused
09:32:01.010 DEBUG [123456] [dial] connecting 203.0.113.21:443 network=tcp attempt=2 mode=serial
09:32:01.029 DEBUG [123456] [dial] connected 203.0.113.21:443 (19ms) attempt=2 local=192.0.2.9:49160
09:32:01.029 INFO [123456] [TCP] main-1 user=42 --> www.example.com:443 match final using direct (29ms)
09:32:01.211 DEBUG [123456] [TCP] closed (211ms) upload_bytes=824 download_bytes=16384 reason=eof
```

`id` 在进程内唯一，`session` 关联父会话，`query` 关联共享的 DNS 查询和上游结果。缓存状态有 `hit`、`miss`、`shared`、`stale`、`bypass`，分别表示命中、未命中、共享正在执行的查询、返回过期响应、绕过缓存。禁用缓存仍可查看解析过程。系统解析使用 `resolver=system`。并发拨号落选时可见 `reason=winner_selected`。

`format: json` 下 `msg` 为事件名。`elapsed_ms` 是得出连接结果前的累计耗时，`duration_ms` 为单次操作或整条流的时长。字节数按用户视角区分上传和下载。

```json
{"time":"2026-12-19T09:32:01.029+08:00","level":"INFO","msg":"connection.open","id":"123456","network":"tcp","inbound":"main-1","elapsed_ms":29,"user":42,"destination":"www.example.com:443","rule":"final","outbound":"direct"}
```

修改级别后，整份配置成功重载才生效。既有连接后续生成的事件遵循新级别，之前的细节无法补录，已写出的记录不会删除。日志不输出认证凭据和业务内容。分享排障日志前仍需检查地址、用户 ID 和节点名称。

## XBoard 面板

每个 `panels[]` 选择一个节点来源。机器模式的最小示例如下。

```yaml
panels:
  - name: main
    type: xboard
    api:
      version: 2
      url: https://panel.example.com
      token-file: secrets/xboard-machine
    machine-id: 1
```

| 相对字段 | 省略时的行为与约束 |
| --- | --- |
| `name`、`type`、`enabled` | 名称唯一，类型为 `xboard`。默认启用 |
| `api.url`、`api.version`、`api.variant` | 地址和版本必填。V2 支持机器和指定节点。V1 只支持节点轮询，变体默认 `uniproxy`，`tidalab` 限 Trojan 和 Shadowsocks |
| `api.token`、`api.token-file`、`api.timeout` | 令牌与令牌文件二选一，机器使用机器令牌，指定节点使用服务端令牌。请求超时默认 `10s` |
| `machine-id` 或 `nodes` | 正整数机器编号与非空节点列表互斥。只接入一个节点也用列表 |
| `nodes[].id`、`protocol`、`name`、`enabled` | 节点 ID 是本面板内唯一的正整数。协议必填，名称默认取面板名和 ID，例如 `main-8`。默认启用 |
| `nodes[].listen-unix`、`use-panel-port` | 默认监听面板端口。Trojan、VMess 指定本地套接字后默认只监听套接字，设为 `true` 可同时监听端口 |
| `node-tls`、`nodes[].tls` | 节点整段覆盖面板的证书设置。文件模式使用 `cert-file` 和 `key-file`，可指定 `ech-key-file`。`allowed-cert-modes` 默认只允许文件，按需设置 `allowed-domains`、`agree-terms`、`http-port`、`dns-zone`、`dns-token-file` |
| `sync.mode`、`sync.max-stale` | 默认轮询，支持 `poll`、`auto`、`notify`、`delta`。默认 `0s` 不限制离线授权时间，可用 `6h` 等正值限制 |
| `sync.pull-interval`、`report.interval` | 初始均为 `1m`，省略时跟随面板策略，显式填写正时长可固定周期 |
| `sync.reconnect.initial-delay`、`max-delay`、`jitter-ratio` | 重连初始 `2s`，最大 `2m`，抖动比例默认 `0`，范围 0 到 1 |
| `report` 内的开关 | `traffic`、`online-users`、`online-devices`、`node-status`、`node-metrics`、`machine-status` 默认启用，实际内容取决于接口能力 |
| `user-policy.rate-limit-scope`、`enforce-device-limit` | 默认 `node-user` 和 `true`。`panel-user` 让同面板、同用户 ID、同速率的节点共享带宽，流量仍按节点记账 |
| `snapshot.enabled`、`encryption-key-file` | 默认启用离线快照，从令牌派生密钥。独立密钥文件使用 32 字节密钥的标准 Base64 文本 |

指定节点模式收到 Xboard 的停用响应，或收到带 `X-Xboard-Node-State: unavailable` 的 HTTP 410 响应后，会关闭该节点并清除离线快照。临时网络故障仍按 `sync.max-stale` 处理。增量同步中，已撤销的用户需要通过全量列表重新确认授权，单独提高凭据版本无法恢复访问。

### 可选权限

两种模式均可省略整个 `permissions`，单独配置一项即可限制对应能力。

| `permissions` 下的字段 | 省略时的行为 |
| --- | --- |
| `protocols` | 机器可启用本机支持且通过校验的面板协议，包括日后新增的分配。指定节点使用各自的 `protocol`。填写清单后，所有启用节点都受其限制 |
| `ports` | 任意有效面板端口。非空列表只允许列出的端口 |
| `accept-routes`、`local-outbounds`、`accept-custom-outbounds` | 默认不接受面板路由，不授权引用具名本地出口或创建自定义出口 |
| `reality-targets`、`plugins`、`unix-socket-dir`、`websocket-host` | 默认不授权面板选择 REALITY 目标、外部插件、套接字路径或额外 WebSocket 主机。插件按名称映射到 `path`、`options` 和 `args` |

## 本地入站

每个 `inbounds[]` 都需要唯一的 `name` 和协议 `type`。`enabled` 默认开启。IP 监听必须同时填写 `listen` 和整数 `port`。例如 `listen: "::"` 配合 `port: 8388` 监听双栈，`listen: 127.0.0.1` 只监听 IPv4 回环。IPv6 地址无需方括号。Trojan 和 VMess 可只填写 `listen-unix`，也可同时配置 IP 和端口。独立 DNS 监听和面板节点沿用各自的格式。

`network` 是可选的目标网络列表，默认允许协议支持的 TCP 和 UDP。只允许其中一种时填写 `network: [tcp]` 或 `network: [udp]`。连接到入站所用的传输方式由协议和 `transport` 决定。

单用户可直接在入站下填写凭据、`limits` 和 `rate-limit`，省略 `id` 时按用户 1 计量。多用户使用 `users` 列表，每项填写唯一的正整数 `id`。每个凭据可直接填写或从单行文本文件读取，例如 `password` 与 `password-file` 二选一。请限制 YAML 和凭据文件的读取权限。

旧配置须把 `protocol` 改为 `type`，拆开地址和端口，去掉 `settings` 层，将参数移到入站下。Shadowsocks 的 `method` 改为 `cipher`，TLS 证书和私钥改用 `certificate` 和 `private-key`，目标网络用 `network`。

| 协议 | 入站参数 | 用户凭据 |
| --- | --- | --- |
| `snell` | `version` 为 5 或 6。直接配置 PSK 时可省略 `auth`，使用列表时显式指定认证模式。v5 使用 `obfs.type`，v6 使用 `mode` | `psk`。共享 PSK 模式使用 `shared-psk-file` 和每人的 `userkey` |
| `shadowsocks` | `cipher`。SS2022 多用户在入站下填写服务端 `password` 或 `server-key-file`，并在 `users` 中填写每人的密钥。外部插件用 `plugin` | `password`，也可用 `key-file` 读取 |
| `vless` | 可选 `flow`、`decryption-file`。可使用 TLS 或 REALITY | `uuid` |
| `vmess`、`trojan` | Trojan 需要 TLS 或 REALITY | VMess 用 `uuid`，Trojan 用 `password` |
| `hysteria2` | `bandwidth.upload` 和 `bandwidth.download` 默认 `0`。可选 `obfs.type` 为 `salamander`，同时填写 `obfs.password-file` | `password` |
| `tuic` | `version` 为 5，`heartbeat`、`auth-timeout`、`congestion-control` 省略时采用协议库默认值。`alpn` 默认 `[h3]`，固定关闭 0-RTT | `uuid` 和 `password` |
| `anytls` | 可选 `padding-scheme` | `password` |
| `mieru` | 可选 `traffic-pattern` | `username` 和 `password` |
| `http`、`socks`、`naive` | Naive 需要 TLS | `username` 和 `password`，SOCKS5 两个字段各限 1 至 255 字节 |

`users[].limits.max-connections` 和 `max-udp-sessions` 默认为 0，不另设用户上限。`users[].rate-limit.upload` 和 `download` 省略时不限速，支持正整数加 `Kbps`、`Mbps`、`Gbps`。所有速率按用户视角填写，上传指客户端发送。Hysteria 2 固定带宽和 Brutal 速率须能换算成整数 Mbps，例如 `50Mbps` 或 `1Gbps`。

| 入站字段 | 适用范围及默认值 |
| --- | --- |
| `certificate`、`private-key`、`reality` | TLS 填写证书链和私钥的文件路径，可选 `ech-key-file`。REALITY 使用 `server-name`、`target`、`short-id`、`private-key-file`。二者互斥 |
| `transport.type` | 可省略整个 `transport`，使用协议原生传输。显式填写时按协议选择 `tcp`、`udp`、`ws`、`httpupgrade`、`h2`、`grpc`、`xhttp`、`mkcp`、`quic` |
| `transport.path`、`host`、`hosts`、`service-name` | WS、HTTPUpgrade、H2、XHTTP 可设路径和主机。`hosts` 仅 H2 可用，`service-name` 仅 gRPC 使用且必填 |
| `transport` 的 QUIC 参数 | `max-streams` 默认 128。Hysteria 2 的 `max-idle-timeout`、`max-stream-receive-window`、`max-connection-receive-window` 默认 `30s`、`4MiB`、`10MiB`。TUIC 其余参数按协议库默认值 |
| `transport` 的 XHTTP 与 mKCP 参数 | XHTTP 可设 `mode`、`padding-bytes`、`max-buffered-posts`、`no-grpc-header`、`no-sse-header`。mKCP 可设 `mtu`、`tti`、`uplink-capacity`、`downlink-capacity`、`max-sending-window`、`cwnd-multiplier`、`seed`、`header.type` |
| `multiplex` | VLESS、VMess、Trojan 可用。`enabled`、`padding` 和 `brutal.enabled` 默认关闭。`protocol` 可选 `smux`、`yamux`、`h2mux`。启用 Brutal 需要多路复用，并填写正值 `brutal.upload` 和 `brutal.download` |

## DNS、路由和出口

| 字段 | 默认值与说明 |
| --- | --- |
| `dns.servers`、`dns.query-timeout` | 默认使用系统解析器，显式上游支持 `udp`、`tcp`、`tls`、`https`、`h3`、`quic`，超时 `3s` |
| `dns.listener.enabled`、`listen`、`network` | 默认关闭，地址 `127.0.0.1:5354`，网络 `[udp, tcp]`。启用需要上游 |
| `dns.cache.enabled`、`negative-ttl-max` | 内存缓存默认开启，负答最多 `30s` |
| `dns.cache.prefetch` | `enabled` 默认关闭，`remaining-ttl-ratio` 默认 `0.1`，`domains` 默认空，`jitter` 默认 `2s`，`retry-interval` 默认 `30s` |
| `dns.cache.optimistic` | `enabled` 默认关闭，`max-stale` 默认 `5m`，`retry-interval` 默认 `30s` |
| `route.concurrent-dial`、`dial-timeout` | 并发拨号默认开启。关闭后逐个拨号。解析和所有候选共享 `5s` 总时限 |
| `route.block-bittorrent` | 默认关闭。开启后在本地入站和面板节点拦截可识别的 BitTorrent 流量 |
| `route.rule-sets[]` | 指定 `name`、`type` 和 `format`。`local` 用 `path`，`remote` 用 HTTPS `url`，`update-interval` 默认 `24h`。格式包括 `domain`、`domain-suffix`、`ip-cidr`、`yaml` |
| `route.rules[]` | 按顺序首条命中生效。每项指定 `action` 为 `direct` 或 `reject`，或用 `outbound` 引用出口，二选一 |
| `route.final` | 未命中时默认 `direct`，也可选择 `reject` 或具名出口 |
| `outbounds[]` | 本地可定义具名直连出口，需要 `name`、`type: direct` 和本机可用的 `bind-address` |

规则的 `domain`、`domain-suffix`、`domain-keyword`、`domain-regex`、`ip-cidr`、`source-ip-cidr`、`port`、`user`、`rule-set` 使用列表。`inbound`、`protocol`、`network` 为单值。同一条件内任一值匹配即可，不同条件同时满足才命中。独立 DNS 监听不携带代理用户身份。

开启 `block-bittorrent` 后，TCP 仍按路由连接目标，在首次上传时检查明文握手。前缀不匹配就立即放行。只有前缀匹配且不足 20 字节时才等待后续数据，最多等待 `300ms`。超时后先转发已收到的前缀，如果后续数据补齐了 BT 握手，仍会断开连接。

UDP 在打开或复用目标套接字前逐包检查，丢弃 UDP Tracker 连接请求、常见 uTP 建连包、以明文 BT 握手开头的 uTP 数据包和 DHT 的 `ping`、`find_node`、`get_peers`、`announce_peer` 查询。同一会话的其他数据包仍可转发。

该开关不依赖端口或域名。加密或混淆的 TCP 握手、HTTP 和 HTTPS Tracker 请求以及已建立的 uTP 会话可能继续通过。可配合域名规则集拒绝已知 Tracker。

**默认直连也适用于本机回环、私网和 Tailscale 地址。** 客户端指定的目标 IP 和域名解析出的每个候选 IP 都按路由判断。未指定地址、组播、链路本地和带区域标识的地址仍会被拒绝。以下片段只放行指定用户到一台 Tailscale 设备的 TCP 443，其他目标包括公网都拒绝。机器本身还需具备访问该设备的网络路径。

```yaml
route:
  rules:
    - inbound: local-vless
      user: [1001]
      network: tcp
      ip-cidr: [100.101.102.103/32]
      port: [443]
      action: direct
  final: reject
```

## 全局资源与超时

| 字段 | 默认值 |
| --- | --- |
| `limits.max-handshakes`、`max-connections`、`max-streams` | `128`、`2000`、`4000` |
| `limits.max-users-per-node`、`max-udp-sessions`、`max-udp-sessions-per-ip` | `50000`、`2000`、`128` |
| `limits.buffers.tcp-relay`、`idle`、`udp-queue` | `96MiB`、`16MiB`、`16MiB`。TCP 预算至少覆盖每条流 16 KiB，空闲预算不能超过 TCP 预算 |
| `timeouts.handshake`、`tcp-idle`、`udp-idle` | `8s`、`30m`、`2m` |
| `timeouts.half-close`、`shutdown` | `30s`、`15s` |
