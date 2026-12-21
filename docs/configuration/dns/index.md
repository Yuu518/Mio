# DNS

[配置](../index.md) / `dns`

代理连接需要解析目标域名时，Mio 使用这里的上游。要给其他应用提供 DNS 服务，还需启用 `listener`。

## 结构

```yaml
dns:
  servers:
    - https://1.1.1.1/dns-query
    - address: quic://dns.adguard-dns.com
      resolvers:
        - https://1.1.1.1/dns-query
        - https://1.0.0.1/dns-query
  query-timeout: 3s
  listener:
    enabled: true
    listen: "127.0.0.1:5354"
    network: [udp, tcp]
  cache:
    enabled: true
    max-memory: 64MiB
    negative-ttl-max: 30s
```

## 字段

### servers

列表项可以是 URL 字符串，也可以是包含 `address` 和可选 `resolvers` 的对象。两种写法可以混用。省略整个 `servers` 列表时，代理目标域名使用系统解析器，绕过 Mio 的 DNS 缓存。启用独立监听、预取、乐观缓存或 DNS 持久化时，必须指定上游。

| 协议 | 示例 | 默认端口 |
| --- | --- | --- |
| UDP | `udp://1.1.1.1` | 53 |
| TCP | `tcp://1.1.1.1` | 53 |
| DNS over TLS | `tls://dns.example.org` | 853 |
| DNS over HTTPS | `https://dns.example.org/dns-query` | 443 |
| DNS over HTTP/3 | `h3://dns.example.org/dns-query` | 443 |
| DNS over QUIC | `quic://dns.example.org` | 853 |

`https` 和 `h3` 省略路径时使用 `/dns-query`。其他协议不接受路径或查询串。URL 不能带用户信息或片段。

Mio 并发查询所有未处于冷却期的上游。A、AAAA 查询优先采用第一份沿 CNAME 链能找到目标地址的响应。若只收到不完整的 CNAME 链，代理解析会在剩余查询时间内继续查询目标，最多跟随 16 层，并检查循环。独立监听返回单份上游响应。要让多个上游返回的地址参与 TCP 拨号，可启用 [multi-dns-dial](../route/index.md#multi-dns-dial)。

每个上游独立复用连接。UDP 使用独立请求 ID 匹配并发响应，截断时回退到 TCP。TCP 和 DoT 每个上游最多同时使用 8 条连接，保留最多 4 条空闲连接。DoQ 通过同一条 QUIC 连接上的独立流查询。面板指定的 DNS 仍然单独查询，不使用全局结果缓存。

#### address 和 resolvers

`address` 是当前上游的 URL。字符串写法等同于只填写 `address`。例如以下两项都使用系统 DNS 解析上游域名。

```yaml
dns:
  servers:
    - tls://dns.example.org
    - address: https://resolver.example.org/dns-query
```

`resolvers` 只负责解析当前上游的域名。省略时使用系统 DNS。显式配置时必须提供非空的 URL 列表，协议可选上表中的任一种，主机必须是 IP 地址。若 `address` 已使用 IP 地址，则不能再指定 `resolvers`。

建立新连接时，Mio 并发查询指定解析器获取 A 和 AAAA 记录，解析和连接共用本次查询的时间预算。所有指定解析器均失败时，该上游查询失败，不会改用系统 DNS。其他上游仍按各自配置查询。TLS 证书校验、SNI 和 HTTP 请求仍使用原始上游域名。

使用相同解析器集合的上游共享引导查询、连接池和独立的内存缓存。引导缓存按 TTL 过期，每组最多 256 条，不写入状态库。已有连接可继续复用。修改 `resolvers` 后重启，旧配置下持久化的业务 DNS 缓存不再恢复。

#### 上游调度

Mio 自动管理每个上游的冷却状态，无需配置。上游连续失败 3 次后冷却 5 秒。冷却结束后，Mio 用下一次实际查询试探恢复，同一上游同时只进行一次试探。试探成功即恢复，失败则冷却时间翻倍，最长 1 分钟。

如果本次查询的正常上游全部失败，Mio 立即并发尝试尚未查询的冷却上游。所有上游都在冷却时，直接并发试探，无需等待冷却结束。每次查询对每个上游最多发起一次请求。

超时、连接错误和 SERVFAIL 等错误计为失败。NXDOMAIN 和 NODATA 是有效响应，会清零连续失败次数，也不会触发回退。收到这两类响应后，Mio 仍会等待其他已查询的上游返回正答，直到收齐结果或超时。调用方取消请求或其他上游胜出导致的取消不计为失败。

### query-timeout

单次查询超时，默认 `3s`，范围 `1ms` 到 `24h`。有冷却上游可供回退时，首轮最多使用剩余时间的三分之二，回退与首轮共用同一超时。代理请求还受 [`route.dial-timeout`](../route/index.md#dial-timeout) 的总时限约束。

使用 [`route.strategy`](../route/index.md#strategy) 的 `prefer-*` 策略时，备用地址先可用，Mio 最多再等首选查询 50ms 就开始拨号。该等待时间不改变单次 DNS 查询的超时。

### listener

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `enabled` | `false` | 是否对外提供独立 DNS 服务 |
| `listen` | `127.0.0.1:5354` | IP 和端口写在同一字符串内。IPv6 示例为 `"[::1]:5354"` |
| `network` | `[udp, tcp]` | 非空列表，取值不能重复 |

独立监听的 TCP 和 UDP 共用 128 个并发查询名额，名额用尽时返回 `SERVFAIL`。独立查询只使用本地路由。查询时有域名和来源 IP，没有代理用户、入站或目标端口。域名被明确拒绝时，Mio 在访问缓存或上游前返回 `NXDOMAIN`。收到响应后还会复核查询域名及答案中的 A、AAAA 和 CNAME 目标。任一目标被拒绝时，整条响应返回 `NXDOMAIN`。

### cache

参阅[内存缓存、预取和乐观缓存](cache.md)。重启后恢复缓存需另行启用 [`state.store-dns`](../state.md#store-dns)。

[完整 DNS 示例](../../../configs/dns.yaml) · [用 dig 验证拒绝规则](../../getting-started.md#独立-dns)
