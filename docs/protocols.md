# 入站和面板接入

[本地示例](../configs/local.yaml) 只启用回环 VLESS。[完整示例](../configs/full.yaml) 中的其他入站需要先准备相应凭据，再去掉该项的 `enabled: false`。凭据文件使用单行文本，每个用户在同一入站中使用唯一的正整数 ID 和唯一的凭据。证书链和私钥用 PEM 格式。

## 入站

| 协议 | 本地凭据文件 | 当前服务端范围 |
| --- | --- | --- |
| `snell` | 见下表 | v5 支持 `none`、`http`、`tls` 混淆。v6 支持 `default`、`unshaped` |
| `hysteria2` | `password-file` | Hysteria 官方 v2 核心，TLS、QUIC、TCP 和 UDP、可选 Salamander |
| `shadowsocks` | `key-file` | 传统 AEAD 使用密码。SS2022 AES-128/256-GCM 支持单密钥和多用户模式，见下文 |
| `vless` | `uuid-file` | TLS、REALITY、额外解密，基础模式或 TCP 上的 `flow` 设为 `xtls-rprx-vision`。Vision 的原生 UDP 命令由协议库限制 |
| `vmess` | `uuid-file` | AEAD，支持可选 TLS |
| `trojan` | `password-file` | TLS 或 REALITY，支持流和数据报 |
| `tuic` | `uuid-file`、`password-file` | v5，TLS 1.3。0-RTT 关闭 |
| `anytls` | `password-file` | TLS，可选 `padding-scheme` |
| `mieru` | `password-file`、`username-file` | 固定端口，`transport.type` 可选 `tcp` 或 `udp`，可选 `traffic-pattern` |
| `socks` | `password-file`、`username-file` | SOCKS5，可选 TLS |
| `http` | `password-file`、`username-file` | HTTP 代理，可选 TLS |
| `naive` | `password-file`、`username-file` | TLS 上的 HTTP/1.1 和 HTTP/2 CONNECT，使用填充帧。仍需真实订阅客户端验证 |

单用户直接在入站下填写凭据，省略 `id` 时使用 1。多用户在 `users` 列表中逐人填写 `id` 和凭据。两种写法都支持直接填写凭据或指定文件，同一凭据只能选择一种。TUIC v5 需要 UUID 和密码。SOCKS5、HTTP、Naive、Mieru 需要用户名和密码。面板模式由 XBoard 下发。

### Shadowsocks 2022

`cipher` 选择 `2022-blake3-aes-128-gcm` 或 `2022-blake3-aes-256-gcm`。密钥分别为 16 或 32 字节随机值的标准 Base64 编码。单密钥模式可以用 `openssl rand -base64 16` 或 `openssl rand -base64 32` 生成密钥，客户端直接使用同一个值。

```yaml
inbounds:
  - name: ss-personal
    type: shadowsocks
    listen: "::"
    port: 8388
    cipher: 2022-blake3-aes-128-gcm
    password: "<单用户密钥>"
```

使用文件时把 `password` 换成 `key-file: secrets/ss2022-single`。只有一项 `users` 且未配置服务端密钥时，也使用单密钥模式。多用户模式将服务端密钥放在入站的 `password` 或 `server-key-file` 中，每个用户使用独立密钥。即使只剩一个用户，配置了服务端密钥时客户端仍使用 `服务端密钥:用户密钥`。

```yaml
inbounds:
  - name: ss-shared
    type: shadowsocks
    listen: "::"
    port: 8389
    cipher: 2022-blake3-aes-128-gcm
    server-key-file: secrets/ss2022-server
    users:
      - id: 7
        key-file: secrets/ss2022-7
      - id: 8
        key-file: secrets/ss2022-8
```

### Snell 和 Hysteria 2

| Snell 认证 | 入站字段 | 用户字段 |
| --- | --- | --- |
| 单用户 | `auth` 设为 `single-psk` | 只写一项，提供 `id` 和 `psk-file` |
| 每用户独立 PSK | `auth` 设为 `per-user-psk` | 每项写 `id` 和 `psk-file` |
| 共享 PSK 和独立 UserKey | `auth` 设为 `userkey`，提供 `shared-psk-file` | 每项写 `id` 和 `userkey-file` |

本地 Snell 必须填写 `version`。直接在入站下写 `psk` 或 `psk-file` 时，`auth` 默认为 `single-psk`。使用 `users` 列表时填写上表中的 `auth`。v5 用 `obfs.type` 选择混淆，v6 用 `mode` 选择模式。XBoard 当前下发的是独立 PSK。v6 多用户 PSK 的长度须为 12 至 255 字节。单用户和共享 PSK 模式使用本地入站配置。

Hysteria 2 只监听 UDP 端口，支持在 QUIC 内转发 TCP 和 UDP。`bandwidth.upload` 和 `bandwidth.download` 按用户视角写为 `50Mbps` 等带单位的值，零表示不设固定值。用户的 `rate-limit` 在 Mio 转发层执行。启用 Salamander 时填写 `obfs.type` 和 `obfs.password-file`，关闭时移除 `obfs`。替换用户口令或 TLS 证书可复用监听器，改变同端口的 QUIC 窗口、混淆或固定带宽参数需重启。TUIC 和 Mieru 在变更用户集合时会重建该监听器。

## 传输和资源

`network` 限制用户能够访问的目标网络。省略时允许入站支持的 TCP 和 UDP。`transport.type` 控制客户端到 Mio 的链路。VLESS、VMess 和 Trojan 可选 TCP、`ws`、`httpupgrade`、`h2`、`grpc`、`xhttp` 和 `mkcp`。WebSocket 和 HTTPUpgrade 用 `transport.path`、`transport.host`，HTTP/2 可使用 `transport.hosts` 列表，gRPC 用 `transport.service-name` 和单流 Tun。`multiplex` 支持 `enabled`、`padding`、`protocol` 和 `brutal`。支持 smux、yamux 和 h2mux，`multiplex.brutal.upload` 和 `multiplex.brutal.download` 在启用时都须填写正速率。Brutal 依赖 Linux 内核支持，未做实机验证。

### REALITY 与 VLESS 额外解密

面板的 `tls: 2` 使用 `tls_settings` 中的服务名、端口、私钥、公钥和短 ID。将对应的目标精确写入面板条目的 `permissions.reality-targets`，例如 `["example.org:443"]`。省略端口时按 443 匹配。默认不允许面板选择任何目标。目标应由管理员确认适合该节点。REALITY 与常规 TLS 或 mKCP 不能同时启用。

本地入站可按下例配置。密钥文件为单行文本。VLESS 的 `decryption-file` 读取完整服务端解密参数，等价于 XBoard 下发的 `decryption`，支持 `mlkem768x25519plus` 的 `native`、`xorpub` 和 `random` 模式。仅使用 REALITY 时省略该文件。

```yaml
inbounds:
  - name: local-reality
    type: vless
    listen: "127.0.0.1"
    port: 10443
    transport: {type: tcp}
    reality:
      server-name: example.org
      target: example.org:443
      short-id: "0123456789abcdef"
      private-key-file: secrets/reality
    decryption-file: secrets/vless-decryption
    users:
      - id: 1001
        uuid-file: secrets/vless-1001
```

### XHTTP 与 mKCP

面板的 `network` 可写 `xhttp`、`splithttp`、`mkcp` 或 `kcp`，参数来自 `networkSettings`。XHTTP 支持 `auto`、`packet-up`、`stream-up`、`stream-one`，读取路径、主机以及 `extra` 中的填充范围、缓冲数和 gRPC、SSE 头选项。支持 HTTP/1.1 和 HTTP/2。XHTTP 暂不接入 ECH。mKCP 监听 UDP，可选 seed 与头类型。没有额外保护的 VLESS 链路不应承载敏感数据。

下列片段分别放入单个入站。两种传输均需固定 IP 和端口。同端口更换这些传输的监听参数或 XHTTP 证书需重启。仅用户变化可保留监听器。

```yaml
transport:
  type: xhttp
  path: /split
  host: example.org
  mode: auto
  padding-bytes: "100-1000"
  max-buffered-posts: 16
```

```yaml
transport:
  type: mkcp
  mtu: 1350
  tti: 50
  uplink-capacity: 5
  downlink-capacity: 20
  header:
    type: none
```

### Shadowsocks 插件

内置 `v2ray-plugin` 的 WebSocket 模式识别 `path`、`host`、`tls`，客户端需关闭插件复用，例如 `mode=websocket;path=/ws;mux=0`。本地可用 `transport.type` 设为 `ws`，搭配 `transport.path`、`transport.host` 和可选的 `tls`。

其他服务端插件通过 SIP003 子进程接入。程序由管理员安装。下例放在面板条目，键名须匹配 `plugin`，参数须完全匹配 `plugin_opts`。本地入站使用单数 `plugin`，在同一对象中写入 `name`、`path`、`options` 和可选的 `args`。指定 `-D` 时，程序路径可相对于工作目录。省略 `-D` 时请填写本机绝对路径。仅本地参数支持 `{listen}` 和 `{target}` 两个占位符。

```yaml
permissions:
  plugins:
    obfs:
      path: /usr/local/bin/obfs-server
      options: obfs=tls
```

按 [shadowsocks-rust 服务端插件约定](https://github.com/shadowsocks/shadowsocks-rust/blob/master/crates/shadowsocks/src/plugin/mod.rs)，插件监听公开地址，转发到 Mio 的回环 TCP 端口。此时 Mio 看到的来源为回环地址，无法区分客户端设备 IP。原生 UDP 仍由 Shadowsocks 处理，`kcptun` 占用 UDP 端口时仅启用 TCP 目标。进程退出后按 1 秒到 1 分钟的退避间隔重新启动。更换同端口外部插件需重启。

UDP 按会话和目标复用套接字，发送前重新核对路由。`timeouts.udp-idle` 默认 2 分钟。`limits.max-udp-sessions` 默认 2000，同时限制总目标套接字数。`limits.max-udp-sessions-per-ip` 默认 128。`users[].limits.max-udp-sessions` 可进一步限制用户。每会话最多 32 个目标。

每个会话可排队 8 个回包，所有会话共用 `limits.buffers.udp-queue`，默认 16 MiB。长度不超过 256 字节的回包占用 256 字节，257 至 1536 字节的回包占用 1536 字节，更大的回包按实际长度计。等待限速期间继续占用额度，读取完成、丢弃或关闭会话时归还。队列满或额度不足时丢包。小回包可能比以前更早触及内存上限，用户流量仍按实际载荷字节数统计。

前两档回包缓冲可复用，空闲时合计最多占用 `limits.buffers.idle` 的八分之一。队列预算不包含协议库、独立收发缓冲、内核套接字和 QUIC 窗口。Shadowsocks 另有每关联 4 个数据报的输入队列，避免限速等待阻塞共享监听。

SS2022 的 TCP 使用 sing-shadowsocks，UDP 使用 shadowsocks-go 的 SS2022 编解码器。关闭 UDP 转发时释放该关联的队列和回包缓冲，单独保留协议会话状态 2 分钟以识别重复报文。相同客户端会话再次发送有效报文时重新检查用户和设备限制。

## XBoard

Mio 按面板和节点自动识别凭据格式，无需增加配置。可先升级 Mio，再升级 XBoard。面板迁移保留了原用户凭据和 SS2022 机器密钥时，原客户端可继续使用。凭据发生变化时需刷新订阅。

旧版 V2 和 V1 UniProxy 的全量列表和新增事件使用用户 `id` 和 `uuid`，删除事件只需 `id`。VMess 和 VLESS 使用 UUID，TUIC 同时用它作密码，SOCKS5、HTTP、Naive、Mieru 同时用它作用户名和密码。SS2022 取 UUID 原始字符串的前 16 或 32 字节做标准 Base64 编码作为用户密钥，机器密钥仍读取节点配置的 `server_key`。其余协议用 UUID 作密码或 PSK。旧版 V1 Tidalab 在 Trojan 或传统 Shadowsocks 的密码字段中传递 UUID。

同一批用户不能混用两种格式。切换到新版需要全量同步。确认新版后，Mio 在 `state.db` 中按面板名称、接口地址、机器 ID 和节点 ID 记录升级状态，即使关闭离线快照也保留该标记。该节点后续收到旧版列表会拒绝更新，增量格式不符时会重新拉取全量列表。同步失败时已有配置仍受 `sync.max-stale` 限制。

新版 V2 和 V1 UniProxy 用户列表及 WebSocket 用户增删事件的顶层字段 `credential_protocol` 必须与当前节点匹配。传统 Shadowsocks 使用 `shadowsocks`，SS2022 分别使用 `ss2022_aes128` 和 `ss2022_aes256`，其他协议使用 Mio 对应的协议名。用户列表及新增、替换事件按用户下发 `id`、`revision`、`credential`、`speed_limit` 和 `device_limit`。`revision` 是同一用户在对应协议的凭据版本，从 1 开始，每次轮换递增。删除事件必须带用户 `id` 和该协议的 `revision`。缺少版本或版本落后的删除消息会触发全量核对。Mio 拒绝缺少版本、字段不匹配或版本倒退的凭据。凭据对象只接受下表中的字段，字段名区分大小写，不能重复或留空。V1 Tidalab 的 Trojan 和传统 Shadowsocks 沿用各自密码字段，另需 `revision`。

| 协议 | `credential` 字段 |
| --- | --- |
| VMess、VLESS | `uuid` |
| TUIC v5 | `uuid` 和 `password` |
| SOCKS5、HTTP、Naive、Mieru | `username` 和 `password` |
| Trojan、AnyTLS、Hysteria 2、传统 Shadowsocks | `password` |
| Snell | `psk` |
| SS2022 AES-128/256 | `key` |

SS2022 机器密钥通过节点配置的 `server_key` 下发，父节点和子节点共享。新版面板新生成的密钥使用标准 Base64 编码的 16 或 32 字节随机值。客户端密码为 `机器密钥:用户密钥`。

[机器示例](../configs/xboard.yaml) 使用 V2。[完整示例](../configs/full.yaml) 还包含指定节点和 V1 UniProxy。V1 只支持 `nodes` 及轮询，`api.variant` 默认为 `uniproxy`，也可设为 `tidalab` 接入 Trojan 或 Shadowsocks。只在回环地址允许明文面板连接。

V2 默认使用 Bearer。只有配置、机器节点列表或握手请求返回 HTTP 422，且明确指出缺少 `token` 时，Mio 才用查询参数重试一次。认证成功后，该客户端的 HTTP 和 WebSocket 请求共用识别结果。更换令牌或重启后重新识别，使用查询参数 30 分钟后会在下一次探测时优先尝试 Bearer。令牌错误、其他校验失败和上报请求不会触发认证重试。V1 和部分旧版 V2 会在 URL 中携带令牌，请从面板和反向代理的访问日志中排除查询串。

- 每个条目用 `api.token` 直接填写单行令牌，或用 `api.token-file` 指向单行令牌文件，两者互斥。节点模式填写服务端令牌，机器模式填写对应机器的令牌。内联令牌用引号包裹，长度上限为 4096 字节。修改内联令牌后重新应用配置，文件令牌仍从原路径读取。
- 两种模式都可省略 `permissions`。省略 `permissions.protocols` 时，机器接受面板分配且 Mio 支持的协议，指定节点使用各自的 `protocol`。填写协议清单后只允许清单内的协议。面板下发路由、创建自定义出口、执行外部插件和指定 REALITY 目标仍须单独授权。
- 启用端口监听时，节点和机器模式都从面板读取监听端口。省略 `permissions.ports` 或设为 `[]` 时允许面板下发 1 至 65535 的端口。填写非空列表后仅接受其中的端口。端口限制与协议授权相互独立。
- `sync.mode` 设为 `auto` 时优先协商 WebSocket 通知，HTTP 定期校准。`delta` 在服务端支持时处理用户新增、替换、删除。`poll` 只轮询。`notify` 只把消息用于触发刷新。默认连接同主机和端口的 WebSocket，单独部署时可通过 `permissions.websocket-host` 授权另一个 WSS 主机及端口。
- 省略 `sync.pull-interval`、`report.interval` 时使用面板同步策略，初始为 1 分钟。收到有效全量列表后，Mio 立即撤销列表中缺失的用户，并应用同版本凭据的最新限速和设备限制。短期保留的增量记录用于防止面板的 15 秒缓存恢复旧凭据。
- 启用 `user-policy.enforce-device-limit` 后，同一面板配置内的入站按用户 ID 共享本机活跃 IP，TCP 和 UDP 共用名额。最后一条本机会话关闭后释放本地引用。不同面板配置独立统计，`user-policy.rate-limit-scope` 只控制带宽。HTTP 设备计数无法精确计算跨机重复 IP，远端计数可能滞后。WebSocket 设备列表可按 IP 去重。设备上报周期建议小于 300 秒。
- `user-policy.rate-limit-scope` 默认为 `node-user`。示例中的 `panel-user` 让本进程同面板、同 ID、相同速率的用户共享带宽。流量账本仍按节点区分。
- V2 根据配置响应选择上报格式。使用 `node_config` 的节点必须同时支持 `report_ack` 和 `report_parts`，即使使用查询参数认证也要核对流标识和批次序号。确认分项回执后，该节点不会退回旧版上报。
- 旧版 V2 的扁平配置从 `base_config` 读取同步间隔。流量和状态分开提交到 `report`，仅在收到 `data: true` 后销账。旧版 V2 和 V1 缺少可核对的批次序号，发送前持久化尝试标记。结果不明时暂停该节点的后续计费发送，重启也不会自动重发，需人工核账。
- V2 机器批量上报先用不含流量的请求确认接口。旧面板不提供批量接口时按节点上报，机器状态单独提交。
- V2 启用 `report.node-metrics` 时，面板的 API 状态按“成功次数/失败次数”显示。统计截至采样时已完成的面板 HTTP API 请求，当前上报的结果计入下一次采样。机器模式下同一机器的节点共享计数，重启 Mio 后从零开始。
- 节点上传和下载速率以每秒字节数上报，使用两次采样间已写入检查点的字节量，短周期曲线可能有延迟。每轮采集一次运行时、各核心 CPU 和可用的系统负载。流量转发不直接查询数据库。
- `permissions.accept-routes` 允许节点私有规则。面板的 block 映射为 `reject`，支持 direct、指定 DNS、授权标签分流。`permissions.local-outbounds` 限制本地出口引用。没有身份的独立 DNS 监听只使用本地规则。
- 若由面板下发 `listen_unix`，必须用 `permissions.unix-socket-dir` 授权路径所在的目录。节点本地指定的 `listen-unix` 优先，无需设置 `permissions.unix-socket-dir`。

### 一个面板配置多个节点

同一面板使用 `nodes` 列表时，只需填写一次 `api`、`sync` 和 `report`。单节点也写入列表。`nodes` 和 `machine-id` 互斥。

每个节点填写唯一的正整数 `id`，并用 `protocol` 指定协议。用 `enabled: false` 可停用单个节点。子项继承面板的 `node-tls`，显式设置节点的 `tls` 会完整替换这一段。例如仅给 Trojan 指定证书时，将 `tls` 写在对应的节点下。

各节点独立连接面板、同步用户、保存快照和上报流量。设备限制按面板共享，`user-policy.rate-limit-scope` 设成 `panel-user` 时也在整个列表内生效。改变节点顺序不会改变节点身份。子项的 `name` 默认是面板名称加连字符和节点 ID，迁移时可显式填写原单节点条目的名称。请保留原令牌来源、节点选项和数据库路径。

### Unix 套接字和端口监听

仅 Trojan 和 VMess 支持 Unix 流套接字。两个入口共用同一节点的传输、TLS、用户、连接限制、限速和流量统计。XHTTP 和 mKCP 需要独立的 IP 端口，不能与 Unix 套接字组合。

| 监听方式 | XBoard 节点模式，面板未下发套接字 | 本地 `inbounds` |
| --- | --- | --- |
| 仅端口 | 保持默认，端口由面板下发 | 填写 `listen` 和 `port` |
| 仅 Unix | 填 `listen-unix`，`use-panel-port` 省略或设为 `false` | 只填 `listen-unix` |
| 同时监听 | 填 `listen-unix` 和 `use-panel-port: true` | 填写 `listen`、`port` 和 `listen-unix` |

以下为现有面板条目中的 `nodes` 片段。节点 1 和 2 保留端口监听，节点 8 同时开放面板端口和套接字。修改面板节点设置后重启 Mio，首次同步成功后新设置才能用于离线恢复。

```yaml
nodes:
  - id: 1
    protocol: shadowsocks
  - id: 2
    protocol: snell
  - id: 8
    protocol: trojan
    listen-unix: /run/mio/trojan.sock
    use-panel-port: true
    tls:
      cert-file: certs/example.org.pem
      key-file: certs/example.org.key
```

相对路径按 `-D` 工作目录或配置文件所在目录解析，解析后的路径最多 107 字节。父目录需存在且允许 Mio 写入。不要让其他进程占用该路径。创建监听失败时会回滚本次新增的监听，保留原有监听。Unix 连接按回环地址统计，无法区分反向代理后的设备 IP。

使用 [Cloudflare Tunnel 的 Unix 回源](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/routing-to-tunnel/protocols/) 时，将上面的 Trojan 节点配置为 WebSocket 和 TLS，客户端路径与面板保持一致。下面是 `cloudflared` 的本地配置片段，`originServerName` 需匹配证书中的域名。

```yaml
ingress:
  - hostname: proxy.example.org
    service: unix+tls:/run/mio/trojan.sock
    originRequest:
      originServerName: proxy.example.org
  - service: http_status:404
```

仅经 Tunnel 提供服务时，删除 Mio 中的 `use-panel-port: true`。Tunnel 的 `unix:` 和 `unix+tls:` 分别承载 HTTP 和 HTTPS，原生 Trojan TCP 无法直接使用这两种回源。默认 systemd 服务将 `/run/mio` 权限设为 `0700`，`UMask` 为 `0077`。请确保 `cloudflared` 进程有权限进入目录并连接套接字。

### 自定义出口

`permissions.accept-custom-outbounds` 默认关闭。仅向受信任面板同时开放它和 `permissions.accept-routes`。面板可通过 `custom_outbounds` 定义节点私有出口，通过 `custom_routes` 的 `outboundTag` 或普通规则的 `action_value` 引用。标签不能覆盖本地出口。下面是面板下发的 JSON 片段。

```json
{
  "custom_outbounds": [
    {
      "tag": "upstream",
      "protocol": "socks",
      "settings": {
        "servers": [{"address": "proxy.example.org", "port": 1080}]
      }
    }
  ],
  "custom_routes": [
    {"type": "field", "domain": ["domain:example.org"], "network": "tcp", "outboundTag": "upstream"}
  ]
}
```

| 出口协议 | 支持范围 |
| --- | --- |
| `freedom`、`direct`、`blackhole`、`reject` | 直连、指定 `sendThrough` 或拒绝 |
| `http`、`socks` | HTTP CONNECT、SOCKS5 的 TCP 连接，可选单个 `users` 项中的 `user` 和 `pass` |
| `shadowsocks` | 单个 `servers` 项中的 `method`、`password`，AEAD 和 SS2022，TCP 和原生 UDP。额外开启 TLS 时仅 TCP |
| `trojan` | 单个 `servers` 项中的 `password`，要求 TLS，支持 TCP 和 UDP |
| `vmess`、`vless` | 单个 `vnext` 项和一个 UUID 用户，TCP 和 UDP。VMess 使用 AEAD，VLESS 出口使用基础模式 |

代理出口支持 TCP 或 raw 传输，可选 `streamSettings.security` 为 `tls` 和 `tlsSettings.serverName`。始终校验证书。代理目标按路由规则匹配。代理上游地址由已授权的面板出口指定，请核对上游的可达范围。代理失败或目标网络不受支持时拒绝该次连接，不回退直连。

## 证书和离线恢复

默认使用本机指定的文件。面板不能指定任意本地私钥路径。下列字段放在同一面板条目内。`encryption-key-file` 保存 32 字节随机密钥的标准 Base64 文本，密钥应置于仅运行账户可读的文件中。`snapshot.enabled` 控制用户快照。即使关闭快照，生成证书仍要配置加密密钥。

```yaml
snapshot:
  enabled: true
  encryption-key-file: secrets/panel-state-key
node-tls:
  cert-file: tls/fullchain.pem
  key-file: tls/privkey.pem
  allowed-cert-modes: [file, content, self]
  allowed-domains: [node.example.org]
  agree-terms: false
  http-port: 80
  dns-zone: example.org
  dns-token-file: secrets/cloudflare
```

`content` 检查证书与私钥配对、有效期和域名。`self` 按许可域名生成自签证书，客户端需要信任该证书。自签证书、ACME 身份和已启用的离线快照加密保存在 `state.path`。

用户快照默认开启。省略独立密钥时，从面板令牌派生快照密钥。快照绑定面板配置和令牌。更换令牌或修改面板配置后，需要重新完成一次同步。将 `snapshot.enabled` 设为 `false` 并重启会删除该面板的离线快照。只清理该项不会删除流量账本或证书。

Mio 启动先恢复节点和用户，再后台请求面板。连接超时或普通 HTTP 错误保留现有授权，收到明确停用、移除成员或有效空用户列表会撤销相应授权。`sync.max-stale` 默认 `0s`，允许无限期离线，期间无法获知新撤销。设为正值后按最后一次成功同步时间计算有效期。首次启动没有有效缓存时仍需要面板可用。

每个节点按用户 ID 单独加密保存用户记录。增删用户、换密码、调整限速或设备限制时，只写入或删除发生变化的用户记录。用户变更、用于防止旧列表覆盖增量的临时标记和节点校验信息在同一笔事务里提交。设置离线期限后，成功同步还会刷新时间。快照版本为 5。用户移除后，更高版本可立即重新加入，同版本恢复需等待面板全量确认。临时记录超出上限时，Mio 单独保留已轮换用户的 ID 和最后版本，直到用户恢复或节点切换凭据协议。清理初始版本记录后，缺少版本记录的新增用户需要全量确认。Tidalab 也保留移除记录。首次升级会丢弃旧的整表和分行认证快照，需要在线重新同步。继续使用原 `state.path` 即可保留流量账本和证书。

内存索引按分区写时复制，未变化的分区直接复用。WebSocket 增量按用户 ID 应用。HTTP 返回完整列表时仍需读取并比较整份响应，顺序变化不会重建用户对象或重写其缓存。单纯更新限速、设备限制不会重建协议认证表。转发时从内存获取授权，不逐连接读数据库。

协议库维护的认证数据与 Mio 的用户缓存分别更新。Hysteria 2、Trojan、Naive 的凭据索引支持增量更新。对使用批量认证接口的协议，只有用户增删、凭据或协议参数变化时才需要重新准备协议认证数据。TUIC 和 Mieru 更新凭据还会重建监听器，可能影响同节点其他连接。

ACME 按需将 `http` 或 `dns` 加入许可列表，确认同意证书机构条款后设置 `agree-terms: true`。HTTP-01 仅使用本地授权的验证端口。DNS-01 当前只支持 Cloudflare，使用本地配置的区域和 API 令牌文件，不把面板变量写入进程环境。后台签发期间保留有效证书，首次签发成功后在下一次同步加载。没有在本次验证中发起公网签发。

ECH 支持 X25519 的 `ECH KEYS` PEM，可在本地入站的 `ech-key-file` 指定。面板节点可在 `node-tls.ech-key-file` 或 `nodes[].tls.ech-key-file` 指定。面板启用 ECH 时也可提供内联密钥，不读取面板给出的任意路径。

## 尚未覆盖

TUIC v4、VLESS 旧 flow、SS2022 多用户 ChaCha20 尚未接入。自定义出口仅支持上表列出的协议和参数。配置能够创建适配器并不涵盖全部客户端和订阅组合。
