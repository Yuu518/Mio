# Mio

[文档首页](docs/README.md) · [快速开始](docs/getting-started.md) · [配置参考](docs/configuration/index.md) · [Linux 部署](docs/linux.md)

Mio 是使用 Go 编写的服务端代理核心，支持本地多入站、TCP 与 UDP 转发、XBoard V1 和 V2。当前为开发版。[本地示例](configs/local.yaml) 监听回环地址，面板节点默认使用面板下发的地址和端口，可用 `permissions.ports` 限定端口。Trojan 和 VMess 也可在本地配置 [Unix 套接字和端口监听](docs/configuration/shared/listen.md#unix-套接字和端口监听)。

**升级前请按[迁移说明](docs/configuration/index.md#迁移配置)更新 YAML。** 新版只接受新格式。公网、私网、回环和 Tailscale 目标统一由 `route.rules` 和 `route.final` 决定。默认 `final: direct` 允许用户连接服务器可达的内网和本机服务，需要隔离时请显式写拒绝规则，或只列出允许的目标并设 `final: reject`。

## Linux 部署

构建产物为单个 Linux amd64 可执行文件 `dist/mio-linux-amd64`。配置示例和服务模板保留在仓库。选好配置并准备凭据后，先运行 `mio check -D /opt/mio`，再运行 `mio run -D /opt/mio`。系统服务、升级和回退见[部署手册](docs/linux.md)。

## 构建与快速检查

使用 Go 1.27.5，入口位于 `cmd/mio`。构建前将 Go 模块、编译缓存和临时目录放在仓库的 `.build-deps` 内。先用 `git check-ignore .build-deps/probe` 确认它被本地排除。在 Linux amd64 上可用以下命令构建并检查 DNS 示例。

```sh
export GOPATH="$PWD/.build-deps/gopath"
export GOMODCACHE="$PWD/.build-deps/gomod"
export GOCACHE="$PWD/.build-deps/gocache"
export GOTMPDIR="$PWD/.build-deps/tmp"
export TMPDIR="$GOTMPDIR"
mkdir -p "$GOTMPDIR" dist
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 go build -mod=readonly -trimpath -ldflags="-s -w" -o dist/mio-linux-amd64 ./cmd/mio
./dist/mio-linux-amd64 check -c configs/dns.yaml
```

配置仅包含 `log`、`state`、`panels`、`inbounds`、`dns`、`route`、`outbounds`、`limits` 和 `timeouts` 九类顶层字段。按需填写，至少要启用一个入站、面板或 DNS 监听。本地入站用 `type` 选择协议，`listen` 和 `port` 分别填写 IP 和端口，协议参数直接放在入站下。面板 API 版本写在 `panels[].api.version`。

`check` 校验 YAML、资源预算、本地认证材料、规则、协议适配器和 DNS 上游语法。不会监听端口、创建状态库或联系面板。启动使用 `mio run -c <配置路径>`。收到 SIGINT 或 SIGTERM 时关闭监听和会话，等待计量写入并关闭数据库。

`timeouts.shutdown` 默认 15 秒。关闭超时会返回错误。进程仍在运行时，后台继续等待会话退出，再完成计量和数据库清理。命令行进程收到关停错误会以非零状态退出，此时最后一批未落盘的数据可能丢失。部署时请为正常关停预留足够时间。

### 工作目录

`-D` 指定已有的工作目录，可以放在 `check` 或 `run` 前后。默认读取其中的 `config.yaml`。例如下面两条命令使用同一份配置。

```sh
mio check -D /srv/mio -c conf/node.yaml
mio -D /srv/mio run -c conf/node.yaml
```

此时 YAML 中的 `secrets/token` 指向 `/srv/mio/secrets/token`。密钥、证书、本地规则、插件和缓存的相对路径都从工作目录解析。绝对路径保持原样。`-state-dir` 优先指定 `state.path` 的根目录，设置 `-D` 后也能写作 `-state-dir data`。

省略 `-D` 时，配置文件中的相对路径沿用 YAML 所在目录，插件和显式指定的 `-state-dir` 仍要求绝对路径。仓库中的示例都设置了 `state.path: data/state.db`。新安装的服务通过 `-D .` 选择工作目录，数据库位置由 YAML 指定。独立进程须使用各自的状态库。密钥、证书、令牌、运行状态请放在仓库之外，示例可复制到部署目录后再填写。

## 示例与当前能力

个人使用 SS2022 时，用 `openssl rand -base64 16` 生成一把密钥，替换下方占位符。客户端使用同一把密钥。示例监听双栈地址，默认允许 TCP 和 UDP。省略 `state` 时，运行账户需要能在工作目录创建 `state.db`。

```yaml
inbounds:
  - name: ss2022
    type: shadowsocks
    listen: "::"
    port: 8388
    cipher: 2022-blake3-aes-128-gcm
    password: "<替换为生成的 Base64 密钥>"
```

[完整配置](configs/full.yaml) 展示所有分组、13 类本地入站、三种 Snell 认证和 Tailscale 分流。使用 [`mixed` 入站](docs/configuration/inbound/mixed.md) 可在同一端口接收 HTTP 和 SOCKS5 代理请求。完整配置引用[本地规则](configs/rules/blocked.txt)及部署目录的证书和凭据。各字段的默认值、适用范围和生效方式见[配置参考](docs/configuration/index.md)。

| 示例 | 用途 |
| --- | --- |
| [本地模式](configs/local.yaml) | 默认启用 VLESS TCP + TLS，需提供 PEM 证书链、私钥和用户 UUID 文件 |
| [DNS 模式](configs/dns.yaml) | 监听回环 UDP 和 TCP。多个上游并发，拒绝的域名在查询缓存和上游之前返回 NXDOMAIN |
| [XBoard 机器模式](configs/xboard.yaml) | 填写面板地址、机器编号和机器令牌。`permissions` 可省略 |
| [XBoard 双协议模式](deploy/linux/xboard-ss-snell.yaml) | 只允许 Shadowsocks 和 Snell 协议族，面板选择加密方式和协议版本。使用面板用户共享限速、设备限制和离线快照 |

- [本地入站](docs/configuration/inbound/index.md#type)列出各协议的监听方式和用户凭据。面板下发的节点另见 [XBoard 配置](docs/configuration/panel/index.md)和[证书授权](docs/configuration/panel/tls.md)。Snell 使用 [reF1nd-main](https://github.com/reF1nd/sing-snell/tree/reF1nd-main) 的 `b932e92962e3`。
- 默认允许协议支持的 TCP 和 UDP 转发。UDP 每个会话最多同时连接 32 个目标。全局会话、套接字、来源 IP、用户和返回队列有独立约束。监听端口使用的传输协议取决于入站类型。
- `dns.servers` 支持 URL 字符串和 [`address`、`resolvers` 对象](docs/configuration/dns/index.md#servers)混用。域名上游省略 `resolvers` 时使用系统 DNS。未指定上游时代理域名使用系统解析器，独立 DNS 监听需配置上游。内存缓存按记录 TTL 主动过期，使用负缓存时受 `negative-ttl-max` 限制。
- [`route.strategy`](docs/configuration/route/index.md#strategy) 控制 TCP 和 UDP 出站的地址族偏好。省略时并发查询 A 和 AAAA，无固定偏好。可选 `prefer-ipv4`、`prefer-ipv6`、`only-ipv4`、`only-ipv6`。使用 `prefer-*` 时，若备用地址先返回，Mio 最多再等首选查询 50ms。
- [`route.concurrent-dial`](docs/configuration/route/index.md#concurrent-dial) 默认开启，同一地址族的可用地址同时拨号。设为 `false` 后使用 Happy Eyeballs，每隔 300ms 交替尝试 IPv4 和 IPv6，失败时立即尝试下一个可用地址。两种模式都保留已发起的尝试，首个成功的连接获胜。`route.dial-timeout` 默认 5 秒，涵盖解析和所有拨号尝试。路由支持域名、后缀、关键词、正则、IP 和来源网段、端口、用户和入站匹配，以及直连、拒绝和绑定源地址的具名直连出口。
- `route.block-bittorrent` 默认关闭。开启后拦截 TCP 明文 BT 握手、UDP Tracker 连接请求、常见 uTP 建连包和 DHT 查询，识别范围见 [BitTorrent 拦截](docs/configuration/route/index.md#block-bittorrent)。
- 修改 YAML 或本地用户凭据后需要重启。Mio 每 2 秒检查运行中使用的 TLS 证书链和配套私钥，验证通过后供新握手使用。[规则集内容](docs/configuration/route/rule-set.md)和 [XBoard 数据](docs/configuration/panel/sync.md)各自独立更新。
- TCP 转发每个方向从 8 KiB 开始，累计传输 64 KiB 后按预算尝试升级到 64 KiB。写入原生 TCP 连接且没有限速的方向，在此后再传输 512 KiB 且单次读取至少 32 KiB 时，可升级到 128 KiB。写入协议封装连接时最多使用 64 KiB。
- `limits.buffers.tcp-relay` 限制活动 TCP 缓冲，至少覆盖每条流 16 KiB。TCP 与 UDP 共用 `limits.buffers.idle` 限制闲置缓冲。UDP 回包按缓冲容量占用 `limits.buffers.udp-queue`。协议库、内核缓冲和用户表另占内存。
- 流量计数器按用户 ID 分为 64 个分区，节点与用户共同标识一份账目。转发时只更新内存计数。`state.traffic-checkpoint-interval` 默认每 5 秒汇总增量，按数据库键排序后每批最多写入 512 条 bbolt 记录。写入失败只恢复未提交的增量，暂缓新流并在后台重试。异常退出可能损失最后一次检查点后的增量。

## 日志

省略 `log` 时，Mio 将 `info` 及以上级别的文本日志写到标准错误，默认服务使用独立的 journald 命名空间。**默认会记录本地用户名称或面板用户 ID，以及请求目标。** 不希望保存这些信息时设置 `level: warn`。改用文件时，可以在 YAML 顶层加入以下配置。示例中的轮转参数均为默认值，按需省略。

```yaml
log:
  level: info
  format: text
  time-zone: local
  output: data/mio.log
  rotation:
    max-size: 16MiB
    interval: 24h
    max-backups: 14
    max-age: 336h
    compress: true
```

- `level` 支持 `off`、`error`、`warn`、`info`、`debug`。`info` 每条 TCP 连接和每个新 UDP 目标记录一次结果。`debug` 增加来源地址、认证、DNS、路由、拨号尝试和关闭统计。`format` 支持 `text` 和 `json`，每行一条。详见[各级日志示例](docs/configuration/log.md#文本日志)。
- `time-zone` 省略或设为 `local` 时跟随服务器时区。在 `log` 下设置 `time-zone: "+0800"` 可固定使用东八区。发往 journald 的日志由系统记录时间。
- `output` 支持 `stdout`、`stderr` 或文件路径。文件模式下运行日志写入文件，文件写入故障会限频报告到标准错误。相对路径按 `-D` 工作目录解析，未设置时按 YAML 所在目录解析，`-state-dir` 只影响数据库。首次运行自动创建缺失的子目录。运行账户需要在日志目录中创建、重命名和删除文件的权限。请为每个进程指定独立的文件。
- 旧配置请删除 `log.access`，保留该字段会导致检查失败。排障时将 `log.level` 调至 `debug`，重现问题后按连接 ID 筛选，再改回日常级别。
- 达到大小上限或时间间隔时轮转，单条记录不拆分。文件名附加 UTC 时间戳。后台使用 gzip 压缩并按归档时间和数量清理。时间单位使用 `s`、`m` 或 `h`，大小单位使用 `KiB`、`MiB` 或 `GiB`。
- 文件和控制台日志均异步处理。队列最多容纳 2048 条记录，达到四分之三时优先丢弃新调试明细。文件写入缓冲为 64 KiB，每 250 毫秒刷新，正常退出时排空。队列满时丢弃新日志，按原级别统计丢弃数量并以 `warn` 汇总。文件写入失败后会退避重试。异常断电可能损失尚未落盘的日志。

```text
2026-12-19 09:32:01.029 +0800 INFO [123456] [TCP] main-1 user=42 --> www.example.com:443 match final using direct (29ms)
2026-12-19 09:32:02.001 +0800 INFO [123457] [TCP] main-2 user=42 --> blocked.example:443 match rule[0] reject (1ms)
```

## DNS 缓存

内存缓存使用 `expiringmap` 主动删除到期记录，不按条目数淘汰。可缓存的同名、同类型、同类别查询共享一次并发请求。最后一个等待者离开时取消前台查询。唯一域名数量和 TTL 都会影响内存峰值。

[DNS 示例](configs/dns.yaml) 列出了三个可独立启用的选项，默认全部关闭。启用时需要开启内存缓存并指定上游。

| 配置项 | 启用后的行为 |
| --- | --- |
| `dns.cache.prefetch` | 命中正答且剩余 TTL 不高于设定比例时尝试后台刷新，默认比例为 10% |
| `state.store-dns` | 和流量计量、远程规则共用 `state.path`。默认每 5 秒异步批量写入，待写数据预算默认 8 MiB。队列满时跳过本次缓存写入，重启后可能重新解析 |
| `dns.cache.optimistic` | 合格正答在 TTL 到期后最多额外保留 5 分钟，返回给客户端的旧记录 TTL 为 0，同时后台刷新。负答和带签名或已认证的响应不参与乐观返回 |

在顶层 `state` 下设置 `store-dns: true` 即可开启持久化。省略或写作 `store-dns: false` 时关闭。需要调整写入参数时可将此字段展开，下面的写法与 `store-dns: true` 等效。

```yaml
state:
  path: data/state.db
  store-dns:
    enabled: true
    flush-interval: 5s
    max-pending-bytes: 8MiB
```

重启时按原到期时间和当前上游配置恢复。刷新失败不会延长最终截止时间。关闭持久化后再次启动会在后台清理 DNS 数据，面板快照和流量记录不受影响。持久化会在本机记录查询结果，请限制状态库的访问权限。

## 外部规则集

以下片段可合并到主配置。使用前将路径和 HTTPS 地址替换为实际来源。多个规则集匹配任意一个即可，外层其他匹配条件仍须满足。

```yaml
route:
  rule-sets:
    - name: denied
      type: local
      format: domain-suffix
      path: rules/denied.txt
    - name: networks
      type: remote
      format: ip-cidr
      url: https://rules.example.com/denied.txt
      update-interval: 24h
  rules:
    - rule-set: [denied, networks]
      action: reject
  final: direct
```

`domain`、`domain-suffix` 和 `ip-cidr` 使用每行一项的文本。外部 `yaml` 文件使用顶层 `rules` 列表，每项仅允许写匹配条件。动作和出口由主配置决定。只加载被引用的来源，单个文件或解压后的响应上限为 8 MiB。

本地规则每 2 秒检查一次。64 KiB 以内的文件每次都核对内容，更大的文件在文件信息未变时每分钟复核内容。远程规则默认每 24 小时检查一次，支持 ETag 和 Last-Modified。首次启动没有可用快照时需成功下载才能开始服务。后续更新失败保留上一版，重启可从同一状态库恢复。配置检查验证规则引用和本地内容，不下载远程文件。更新后新连接和 DNS 查询立即使用新规则。

## XBoard

在面板的 `api` 下直接填写 `token`，或使用 `token-file: secrets/xboard-main` 从文件读取。每个启用的面板条目只能选择一种方式。同一面板的多个节点可以共用地址和服务端令牌。请限制配置文件和备份的读取权限，分享前删除令牌。

```yaml
panels:
  - name: main
    type: xboard
    api:
      version: 2
      url: https://panel.example.com
      token: "REPLACE_WITH_XBOARD_SERVER_TOKEN"
    sync:
      mode: auto
    nodes:
      - {id: 1, protocol: shadowsocks}
      - {id: 2, protocol: snell}
      - id: 8
        protocol: trojan
        tls:
          allowed-cert-modes: [file]
          cert-file: certs/example.pem
          key-file: certs/example.key
```

迁移已有节点时，在每个节点下用 `name` 保留原面板条目名称，同时保持 URL、令牌和节点设置不变，以便复用离线快照和待上报流量。新节点可省略名称，Mio 会用面板名和 ID 生成稳定的名称，例如 `main-2`。

Mio 自动识别旧版 UUID 和[独立协议凭据](docs/configuration/panel/compatibility.md#独立协议凭据)。[切换凭据格式](docs/configuration/panel/compatibility.md#迁移)时需要全量同步。用户凭据或 SS2022 机器密钥发生变化时，受影响的用户需要刷新订阅。

V2 机器模式从面板拉取成员，共享机器凭据和控制连接。只接入一个节点时，在 `nodes` 中保留一项，使用服务端令牌。`nodes` 和 `machine-id` 互斥。生产接入需要 HTTPS。支持 HTTP 条件拉取、WebSocket 通知或增量同步。

[REALITY、XHTTP、mKCP 和 Shadowsocks 插件](docs/configuration/panel/compatibility.md#传输映射) · [VLESS 额外解密](docs/configuration/inbound/vless.md#decryption-file) · [面板自定义出口](docs/configuration/panel/outbound.md)

默认从 `state.path` 加载加密的节点配置和用户记录，再在后台联系面板。连接失败时沿用上次确认的授权，`sync.max-stale` 默认为 `0s`，表示不设离线时限。对停用时效有要求的节点可改为 `6h` 等正值。断网期间无法获知新撤销，恢复同步后按面板结果更新并关闭失效会话。内存索引和数据库按用户增量更新，未变化的用户记录不重写。此设置与 DNS 持久化相互独立。

V2 自动识别认证方式、配置格式和流量回执，无需增加配置。默认使用 Bearer，旧接口明确要求 `token` 时使用查询参数。反向代理访问日志应排除查询串。流量按节点分批，保存后才发送。支持分项回执时，匹配流标识和序号再销账，超过 29 天的未确认批次暂停重试。旧版 V2 和 V1 缺少分项回执，发送结果不明时保留批次并暂停自动重发，需人工核账。V1 支持 UniProxy 和两种 Tidalab。带宽限制可选节点用户或同面板用户共享。同一面板配置下，同一用户跨入站使用相同来源 IP 只占一个设备名额。跨机器设备统计可能存在同步延迟。

## 验证与待办

在仓库根目录执行 `go test ./...` 可运行全部测试。`test/_packages/` 按源码包路径存放需要访问包内成员的测试，`test/overlay.json` 将这些文件映射回对应的包。新增或重命名这类文件时同步更新映射，`test/architecture_test.go` 会检查遗漏。仅依赖公开接口的测试可直接放在 `test/` 或相应的子目录。

单独测试某个源码包、筛选用例、运行基准或启用竞态检测时，显式传入映射，让 Go 直接将参数应用到目标包。

```sh
go vet '-overlay=test/overlay.json' ./...
go test '-overlay=test/overlay.json' -run '^TestOfflineBillingRecovery$' ./server
go test '-overlay=test/overlay.json' -mod=readonly -race -count=5 -shuffle=on ./...
go test '-overlay=test/overlay.json' -run '^$' -bench '^Benchmark(ParallelRelay|BusyRelay|Relay)$' -benchtime=7s -benchmem ./common/relay
go test '-overlay=test/overlay.json' -run '^$' -bench '^Benchmark(Acquire|Checkpoint|FlowChurn|UDPReply|SnellRelay|RuleScan)$' -benchmem ./service/accounting ./server ./route/rule
```

测试在回环地址启动客户端、目标端、DNS 和模拟面板，使用临时状态库。竞态检测需要支持 cgo 的工具链。TCP 基准比较单路、16 路以及 16 路叠加 4080 名模拟用户计量的场景。压力测试的写入间隔分别为 10、10 和 100 毫秒。Snell 6 基准单独测量加密链路的上传和下载。所有回环测试都不经过物理网卡。

公开证书签发、其他客户端及 7 天长稳仍需验证。Hysteria 1 不在计划内。

## 目录

命令入口将 `include.Lookup` 传给 `mio.Check` 或 `mio.StartContext`。核心通过 `adapter.Inbound` 读取凭据、构造服务并接收已认证的连接和目标地址。支持出站的协议还实现 `adapter.Connector`。只有协议实现、对应的包内测试和 `test/client` 可以直接导入 sing 系列库。`test/architecture_test.go` 检查第三方依赖、具体协议和测试包的导入范围。

| 路径 | 职责 |
| --- | --- |
| `cmd/mio` | 命令解析、配置检查、运行和退出信号 |
| 根包 `mio` | 对外提供 `Check`、`Start`、`StartContext` 和 `Server` |
| `server` | 启停、节点发布、监听器、会话管理、证书轮换和资源回收 |
| `option`、`constant` | YAML 配置结构、默认值、资源约束和公共常量 |
| `adapter`、`include` | 入站、出站和连接接口，以及内置协议注册 |
| `protocol/<协议名>`、`protocol/singbridge` | 协议实现和 sing 类型转换 |
| `common/listener`、`common/tls` | 监听器、证书加载和 ECH 密钥解析 |
| `transport` | HTTP/2、WebSocket、SIP003 和 Xray 传输 |
| `route`、`route/rule` | 连接路由、TCP 转发、UDP 目标校验、规则匹配和规则集更新 |
| `common/dialer`、`common/relay`、`common/bittorrent` | 并发拨号、限速、缓冲预算和 BT 检测 |
| `dns`、`dns/transport` | 多上游解析、缓存持久化、DNS 监听和传输 |
| `log` | 日志格式、告警限频、异步写入和文件轮换 |
| `service/accounting` | 单库检查点与待上报批次 |
| `service/panel`、`service/panel/xboard` | 面板同步、设备计数、离线恢复、配置转换、上报与回执 |
| `common/userindex`、`common/expiringmap` | 用户索引、版本差异比较和主动到期 |
| `test` | 公开接口测试、包内测试与基准、依赖边界检查、回环客户端和模拟 DNS |
