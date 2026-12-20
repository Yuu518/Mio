# Mio 配置参考

Mio 读取单个 YAML 文档，默认文件名为 `config.yaml`，最大 8 MiB。自行管理用户时配置 [`inbounds`](inbound/index.md)，从 XBoard 同步节点和用户时配置 [`panels`](panel/index.md)。两者可以同时启用，共用[路由](route/index.md)和[资源限制](limits.md)。如果两者都不启用，必须开启[独立 DNS 监听](dns/index.md#listener)。

[文档首页](../README.md) · [快速开始](../getting-started.md) · [完整示例](../../configs/full.yaml) · [检查](#检查) · [重载](#生效方式) · [迁移](#迁移配置)

## 结构

下面列出全部顶层字段。实际配置只需保留使用的部分。这个示例开启回环地址的 DNS 监听，可以直接检查。

```yaml
log: {}
state: {}
panels: []
inbounds: []
dns:
  servers: [udp://1.1.1.1]
  listener:
    enabled: true
route: {}
outbounds: []
limits: {}
timeouts: {}
```

## 字段

| 字段 | 格式 | 省略时 |
| --- | --- | --- |
| `log` | [日志](log.md) | 以 `info` 级别写到标准错误 |
| `state` | [状态库](state.md) | 运行时使用 `state.db` |
| `panels` | [XBoard 面板](panel/index.md)列表 | 不连接面板 |
| `inbounds` | [本地入站](inbound/index.md)列表 | 不创建本地代理监听 |
| `dns` | [DNS](dns/index.md) | 代理请求使用系统解析器，不提供独立监听 |
| `route` | [路由](route/index.md) | 默认直连 |
| `outbounds` | [出站](outbound.md)列表 | 可使用内置直连和拒绝动作 |
| `limits` | [资源限制](limits.md) | 使用默认并发和缓冲上限 |
| `timeouts` | [超时](timeouts.md) | 使用默认握手、空闲和关停时间 |

> **上线前检查访问范围。** 默认直连包括服务器可达的回环、私网和 Tailscale 服务。只开放指定目标时，先写[允许规则](route/rule.md#只允许访问一项服务)，再设 `route.final: reject`。默认日志会记录本地用户名称或面板用户 ID，以及目标地址。

### 值的格式

| 类型 | 示例 | 说明 |
| --- | --- | --- |
| 布尔值 | `true`、`false` | 不加引号 |
| 时长 | `500ms`、`5s`、`2m`、`24h` | 一天写成 `24h` |
| 容量 | `64KiB`、`16MiB`、`1GiB` | 非负整数加二进制单位 |
| 速率 | `512Kbps`、`50Mbps`、`1Gbps` | 正整数加单位，按用户视角区分上传和下载 |
| 列表 | `[tcp]`、`[443, 8443]` | 只有一项也保留列表形式 |
| 字符串 | `"001234"`、`"+0800"` | 短 ID、令牌和时区偏移建议加引号 |

## 检查

```sh
mio check -D /opt/mio
mio run -D /opt/mio
```

`check` 校验配置、启用的本地凭据、协议参数、资源预算、本地规则、上游格式和文件访问条件。它不会占用监听端口、创建数据库、联系面板或下载远程规则。检查成功时退出码为 0，使用文件日志时可以没有终端输出。

`run` 启动服务。收到 SIGINT 或 SIGTERM 后关闭监听和会话，等待计量写入并关闭状态库。

### 工作目录

| 参数 | 用途 |
| --- | --- |
| `-D` | 切换到已有目录。相对配置路径和配置内的相对路径都从这里解析 |
| `-c` | 指定配置文件，默认 `config.yaml`。省略 `-D` 时配置内的相对路径以 YAML 所在目录为准，插件程序需用绝对路径 |
| `-state-dir` | 只指定 [`state.path`](state.md#path) 的根目录。省略 `-D` 时必须用绝对路径 |
| `-systemd` | 供 [systemd 单元](../../deploy/linux/mio.service)使用，启用服务通知和日志集成 |

例如 `mio check -D /srv/mio -c conf/node.yaml` 读取 `/srv/mio/conf/node.yaml`。其中的 `secrets/token` 指向 `/srv/mio/secrets/token`。去掉 `-D` 并以绝对路径指定同一份 YAML 时，它指向 `/srv/mio/conf/secrets/token`。

## 生效方式

每 2 秒检查 YAML 和启用的本地凭据、密钥、证书文件的修改时间与大小。解析、校验或准备失败时，服务继续使用原配置。

| 变更 | 生效时间 |
| --- | --- |
| `log.level` | 重载成功后生成的日志 |
| 本地用户、用户限速和连接数限制、常规监听、证书和密钥 | 重载后生效。删除用户或更换凭据会断开对应用户的连接 |
| `route.rules`、`route.rule-sets`、`route.final`、`route.concurrent-dial`、`outbounds` | 重载后的新连接和相关查询 |
| `route.block-bittorrent` | 新 TCP 连接和后续 UDP 包 |
| 其他日志设置、[`route.strategy`](route/index.md#strategy)、`route.dial-timeout`、`state`、`panels`、`dns`、`limits`、`timeouts` | 重启 |
| 同端口更换 Shadowsocks 插件、修改 XHTTP 或 mKCP 监听参数（含 XHTTP 证书和私钥）、切换 UDP 协议或修改部分 QUIC 参数 | 重启 |

[规则集](route/rule-set.md)内容独立更新。Mio 每 2 秒检查引用的本地文件，远程规则集按 `update-interval` 刷新，默认每 24 小时一次。

一次重载应用整份配置。若同时修改了需要重启的字段，其他改动也会暂缓。先以运行账户执行 `mio check`，再按[部署手册](../linux.md#更新与回退)重启。

## 迁移配置

未知字段会导致检查失败。旧文件可按下表逐项迁移，保留原节点名和状态库路径。旧的本地数字 ID 不会自动映射到新名称，`default` 仍使用内部编号 1。

| 旧写法 | 当前写法 |
| --- | --- |
| 顶层 `version` | 删除。面板 API 版本写在 `panels[].api.version`，Snell 和 TUIC 版本写在相应入站下 |
| `log.access` | 删除，使用 [`log.level`](log.md#level) |
| 本地 `listeners`、`protocol` 和 `settings` | 改用 `inbounds`、`type`，协议参数直接放在入站内。XBoard 指定节点仍用 `protocol` |
| 本地入站的 `id`、`users[].id` | 单用户简写删除 `id`，用户列表改填 [`name`](shared/user.md#name)。Mixed 只使用用户名。同步将本地路由的 [`user`](route/rule.md#user) 改为名称。XBoard 保留数字 ID |
| 本地监听地址包含端口 | 拆成 [`listen` 和 `port`](shared/listen.md)。DNS 监听仍写成 `IP:端口` |
| `target-networks` 或单独的 UDP 开关 | 用 [`network`](shared/listen.md#network) 限制目标网络 |
| Shadowsocks 的 `method` | [`cipher`](inbound/shadowsocks.md#cipher) |
| 本地入站的 TLS 证书和私钥 | [`certificate` 和 `private-key`](shared/tls.md) |

## 日志与状态

运行日志和[状态库](state.md#保存的数据)分别保存。要减少访问记录，调整日志级别。要在重启后保留解析结果，开启 [DNS 持久化](state.md#store-dns)。

### 日志级别与示例

例如下列 `info` 记录中，用户 42 请求的目标被第一条本地路由规则拒绝。排查时可用连接 ID `123457` 关联同一请求的其他事件。

```text
09:32:02.001 INFO [123457] [TCP] main-2 user=42 --> blocked.example:443 match rule[0] reject (1ms)
```

[按级别查看输出](log.md#level) · [追踪一次拨号](log.md#按连接排查) · [JSON 格式](log.md#json-日志)

## XBoard 面板

使用机器令牌时选择[机器模式](panel/index.md#结构)。使用服务端令牌时列出[指定节点](panel/index.md#指定节点)。首次同步成功后再验证[离线恢复](panel/sync.md#snapshot)。

### 可选权限

面板负责分配节点，本地配置决定可接受的[协议、端口和其他权限](panel/permissions.md)。需要签发或下发证书时另行配置[证书模式](panel/tls.md)。

## 本地入站

先[选择协议](inbound/index.md)，再填写[监听地址](shared/listen.md)和[用户凭据](shared/user.md)。客户端使用 WebSocket、gRPC 等方式接入时，在同一入站中添加[传输字段](shared/transport.md)。

## DNS、路由和出口

请求域名时，Mio 先检查[路由条件](route/rule.md)，再按需查询 [DNS](dns/index.md)。解析出的候选地址会分别匹配规则，决定是拒绝、直连还是[绑定源地址](outbound.md)。

[DNS 缓存](dns/cache.md) · [外部规则集](route/rule-set.md) · [BitTorrent 拦截](route/index.md#block-bittorrent)

## 全局资源与超时

增加并发流数时一起核对 [TCP 缓冲预算](limits.md#buffers)。遇到连接提前关闭时，按[握手、空闲和半关闭阶段](timeouts.md)检查对应时限。

[文档首页](../README.md) · [本地入站](inbound/index.md) · [XBoard 面板](panel/index.md)
