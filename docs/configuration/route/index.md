# 路由

[配置](../index.md) / `route`

路由决定一个目标是直连、拒绝，还是通过指定出站访问。本地入站和面板节点都使用本地路由。

## 结构

下例优先使用 IPv4，并使用 Happy Eyeballs 交替尝试 IPv4 和 IPv6。删除 `strategy` 这一行后，Mio 从最先可用的地址开始拨号。

```yaml
route:
  strategy: prefer-ipv4
  concurrent-dial: false
  multi-dns-dial: false
  dial-timeout: 5s
  block-bittorrent: false
  rule-sets: []
  rules:
    - domain-suffix: [denied.example]
      action: reject
  final: direct
```

## 字段

### rules

有序的[路由规则](rule.md)列表。先检查本地规则，再检查经授权的[面板规则](../panel/permissions.md#accept-routes)，最后使用 `final`。第一条命中的规则决定结果。

请求域名时，Mio 先检查已有条件。若匹配还需要 IP，则等待解析。拿到地址后，保留原域名，逐个检查候选 IP。要优先拒绝某个网段，把该网段的拒绝规则放在宽泛的域名放行规则之前。

### rule-sets

[规则集](rule-set.md)列表。每个来源需要名称和格式。先在这里声明，再用 `rules[].rule-set` 引用。

### final

没有命中规则时使用的动作或出站名称。默认 `direct`，可指定 `reject` 或[具名出站](../outbound.md)。

> 默认直连也允许访问服务器可达的回环、私网和 Tailscale 地址。只需开放少数目标时，使用[允许列表](rule.md#只允许访问一项服务)并将 `final` 设为 `reject`。

未指定地址、组播地址、链路本地单播地址及带区域标识的地址会在匹配前被拒绝。

### strategy

可选。控制 TCP 和 UDP 出站连接使用的 IP 地址族。省略时并发查询 A 和 AAAA，最先通过路由筛选的地址先拨号，无固定偏好。显式填写 `auto` 或留空会导致配置检查失败。新增、修改或删除此项均需重启。

| 取值 | 域名解析 | 拨号顺序 |
| --- | --- | --- |
| `prefer-ipv4` | 并发查询 A 和 AAAA | 首选 IPv4，备用 IPv6 |
| `prefer-ipv6` | 并发查询 A 和 AAAA | 首选 IPv6，备用 IPv4 |
| `only-ipv4` | 只查询 A | 仅允许 IPv4 |
| `only-ipv6` | 只查询 AAAA | 仅允许 IPv6 |

使用 `prefer-*` 时，若备用地址先通过路由筛选，Mio 最多再等首选 DNS 查询 **50ms**。期间拿到可用的首选地址就立即拨号。首选查询失败、没有可用的首选地址或等待到期时，立即尝试备用地址。尚未结束的 DNS 查询仍可返回候选地址，后续拨号由 [`concurrent-dial`](#concurrent-dial) 控制。

客户端直接指定 IP 时不查询 DNS。`prefer-*` 允许两种地址，`only-*` 拒绝另一种地址。使用[面板代理出站](../panel/outbound.md)时，策略也适用于连接上游代理服务器。独立 DNS 监听不受此项影响。

UDP 在创建套接字成功后就确定了目标地址。发包后未收到回复不会触发回退。

### concurrent-dial

默认 `true`。Mio 将地址去重并按路由规则筛选。两种模式都会保留已发起的拨号，首个成功的连接接收业务数据，其余尝试取消。此开关不改变 DNS 查询方式。

**`true` 并发拨号**。无偏好时，所有可用地址一经解析即可同时拨号。使用 `prefer-*` 时，先同时尝试所有可用的首选地址。首选拨号全部失败或开始后 300ms 仍未成功，就同时尝试可用的备用地址。如果备用地址因首选 DNS 等待到期而先开始拨号，之后返回的首选地址可立即参与。

**`false` 使用 Happy Eyeballs**。每次启动一个新尝试。若连接仍未建立，每隔 **300ms** 再尝试一个地址。任一尝试失败时，立即尝试下一个可用地址，并从这次拨号重新计时。

两种地址族都有候选时，IPv4 和 IPv6 交替拨号，各自保持 DNS 返回顺序。只有一个地址族可用时，按相同间隔继续尝试该地址族，包括 `only-ipv4` 和 `only-ipv6`。如果间隔已过才拿到下一个地址，立即尝试。

例如，使用 `prefer-ipv4` 且两个地址族各有两个可用地址。假设所有尝试都还没有成功或失败，从第一次拨号开始计算。

| 启动时间 | `concurrent-dial: true` | `concurrent-dial: false` |
| --- | --- | --- |
| 0ms | IPv4 第一个和第二个地址 | IPv4 第一个地址 |
| 300ms | IPv6 第一个和第二个地址 | IPv6 第一个地址 |
| 600ms | — | IPv4 第二个地址 |
| 900ms | — | IPv6 第二个地址 |

### multi-dns-dial

默认 `false`，每个地址族只使用首个有效 DNS 响应中的地址。设为 `true` 后，在配置多个 [DNS 上游](../dns/index.md#servers) 的情况下，TCP 拨号会边解析边尝试连接。各上游返回的地址依次去重、检查路由并加入拨号队列。首个连接成功后取消其余尝试。UDP 目标、系统解析和指定单个 DNS 的面板规则保持原来的行为。

`concurrent-dial: true` 时首批地址保持原有并发行为，每次拨号最多并行尝试 8 个后续批次的地址。关闭并发拨号时，后续地址沿用 Happy Eyeballs 的等待间隔。新地址不会重置首选地址族的等待时间或拨号总时限。

启用 DNS 缓存后，额外地址仅保存在内存中，随所属缓存记录一起淘汰，且各自受原始 TTL 限制。独立 DNS 监听仍返回单份上游报文。

### dial-timeout

默认 `5s`，范围 `1ms` 到 `24h`。域名解析、等待间隔和所有拨号尝试共用该时间。启动新的拨号不会延长总时限。修改此项需要重启。

客户端直接请求 IP 时，TCP 直连 **500ms** 仍未建立就向同一地址再拨号一次，首个成功的连接获胜。此行为不受 [`concurrent-dial`](#concurrent-dial) 影响，不适用于 UDP 和代理出站。

### block-bittorrent

默认 `false`。设为 `true` 后按报文内容识别，不依赖固定端口或域名。修改此项需要重启。

| 流量 | 处理方式 |
| --- | --- |
| TCP | 入站握手已缓存明文时，在解析域名和出站建连前检查 BitTorrent 握手。没有可用明文时立即建连，在首次上传时检查 |
| UDP | 打开或复用目标套接字前逐包检查。丢弃 UDP Tracker 连接请求、常见 uTP 建连包、以明文握手开头的 uTP 数据包，以及 DHT 的 `ping`、`find_node`、`get_peers`、`announce_peer` 查询 |

Shadowsocks、Shadowsocks 2022 和 Trojan 支持在建连前检查已缓存的明文。没有缓存或使用其他入站协议时，不等待客户端先发数据，目标服务可以先发送欢迎消息。

TCP 前缀不匹配时立即放行。前缀相符但不足 20 字节时，最多等 300 毫秒，期间继续读取下一帧，不更改连接的读取超时。超时后建立尚未建立的出站连接并转发已收到的前缀，后续数据补齐握手仍会断开连接。UDP 同一会话内的其他包仍可转发。

加密或混淆的握手、HTTP 和 HTTPS Tracker 请求、已建立的 uTP 会话可能继续通过。可另用域名规则集拒绝已知 Tracker。
