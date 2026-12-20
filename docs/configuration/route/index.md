# 路由

[配置](../index.md) / `route`

路由决定一个目标是直连、拒绝，还是通过指定出站访问。本地入站和面板节点都使用本地路由。

## 结构

下例优先使用 IPv4。要让 IPv4 和 IPv6 同时参与拨号，删除 `strategy` 这一行。

```yaml
route:
  strategy: prefer-ipv4
  concurrent-dial: true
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

可选。控制 TCP 和 UDP 出站连接使用的 IP 地址族。省略时并发查询 A 和 AAAA，按结果返回顺序处理，无固定偏好。显式填写 `auto` 或留空会导致配置检查失败。新增、修改或删除此项均需重启。

| 取值 | 域名解析 | 拨号顺序 |
| --- | --- | --- |
| `prefer-ipv4` | 并发查询 A 和 AAAA | 先尝试 IPv4，失败后尝试 IPv6 |
| `prefer-ipv6` | 并发查询 A 和 AAAA | 先尝试 IPv6，失败后尝试 IPv4 |
| `only-ipv4` | 只查询 A | 仅允许 IPv4 |
| `only-ipv6` | 只查询 AAAA | 仅允许 IPv6 |

使用 `prefer-*` 时，即使备用地址先返回，也会等待首选地址。首选查询失败、没有可用地址、所有地址均被路由拒绝或拨号全部失败时，立即尝试可用的备用地址。为避免首选地址耗尽[拨号超时](#dial-timeout)，从有备用地址通过路由筛选起，首选解析和拨号最多再使用剩余时间的一半。没有可用备用地址时，首选地址可用完整时限。

客户端直接指定 IP 时不查询 DNS。`prefer-*` 允许两种地址，`only-*` 拒绝另一种地址。使用[面板代理出站](../panel/outbound.md)时，策略也适用于连接上游代理服务器。独立 DNS 监听和缓存预热不受此项影响。

UDP 在创建套接字成功后就确定了目标地址。发包后未收到回复不会触发回退。

### concurrent-dial

默认 `true`。Mio 将返回的地址去重并按规则筛选，再并发拨号，首个成功的连接接收业务数据。使用 `prefer-*` 时，只在同一地址族内并发拨号。改为 `false` 后逐个拨号，不改变 `strategy` 指定的 DNS 查询方式和地址族顺序。

### dial-timeout

默认 `5s`，范围 `1ms` 到 `24h`。域名解析和所有拨号尝试共用该时间。修改此项需要重启。

### block-bittorrent

默认 `false`。设为 `true` 后按报文内容识别，不依赖固定端口或域名。热重载后对新 TCP 连接和后续 UDP 包生效。

| 流量 | 处理方式 |
| --- | --- |
| TCP | 路由建连后检查首次上传的明文 BitTorrent 握手。前缀不匹配立即放行 |
| UDP | 打开或复用目标套接字前逐包检查。丢弃 UDP Tracker 连接请求、常见 uTP 建连包、以明文握手开头的 uTP 数据包，以及 DHT 的 `ping`、`find_node`、`get_peers`、`announce_peer` 查询 |

TCP 前缀相符但不足 20 字节时，最多等待 300 毫秒。超时后转发已收到的前缀，后续数据补齐握手仍会断开连接。UDP 同一会话内的其他包仍可转发。

加密或混淆的握手、HTTP 和 HTTPS Tracker 请求、已建立的 uTP 会话可能继续通过。可另用域名规则集拒绝已知 Tracker。
