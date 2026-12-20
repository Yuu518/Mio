# 路由

[配置](../index.md) / `route`

路由决定一个目标是直连、拒绝，还是通过指定出站访问。本地入站和面板节点都使用本地路由。

## 结构

```yaml
route:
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

### concurrent-dial

默认 `true`。并发查询 A 和 AAAA，将返回的地址去重后按规则筛选，允许的候选并发拨号。首个成功的连接接收业务数据。改为 `false` 后逐个拨号，A 和 AAAA 查询仍可并发。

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
