# DNS

[配置](../index.md) / `dns`

代理连接需要解析目标域名时，Mio 使用这里的上游。要给其他应用提供 DNS 服务，还需启用 `listener`。

## 结构

```yaml
dns:
  servers:
    - https://1.1.1.1/dns-query
    - quic://dns.adguard-dns.com
  query-timeout: 3s
  listener:
    enabled: true
    listen: "127.0.0.1:5354"
    network: [udp, tcp]
  cache:
    enabled: true
    negative-ttl-max: 30s
```

## 字段

### servers

上游 URL 列表。省略时代理域名使用系统解析器，绕过 Mio 的 DNS 缓存。启用独立监听、预取、乐观缓存或 DNS 持久化时，必须指定上游。

| 协议 | 示例 | 默认端口 |
| --- | --- | --- |
| UDP | `udp://1.1.1.1` | 53 |
| TCP | `tcp://1.1.1.1` | 53 |
| DNS over TLS | `tls://dns.example.org` | 853 |
| DNS over HTTPS | `https://dns.example.org/dns-query` | 443 |
| DNS over HTTP/3 | `h3://dns.example.org/dns-query` | 443 |
| DNS over QUIC | `quic://dns.example.org` | 853 |

`https` 和 `h3` 省略路径时使用 `/dns-query`。其他协议不接受路径或查询串。URL 不能带用户信息或片段。

多个上游并发查询，优先采用最先返回的非空成功响应。若先收到空答或否定答复，Mio 会继续等待其他上游，直到收齐结果或超时。

### query-timeout

单次查询超时，默认 `3s`，范围 `1ms` 到 `24h`。代理请求还受 [`route.dial-timeout`](../route/index.md#dial-timeout) 的总时限约束。

使用 [`route.strategy`](../route/index.md#strategy) 的 `prefer-*` 策略时，备用地址先可用，Mio 最多再等首选查询 50ms 就开始拨号。该等待时间不改变单次 DNS 查询的超时。

### listener

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `enabled` | `false` | 是否对外提供独立 DNS 服务 |
| `listen` | `127.0.0.1:5354` | IP 和端口写在同一字符串内。IPv6 示例为 `"[::1]:5354"` |
| `network` | `[udp, tcp]` | 非空列表，取值不能重复 |

独立查询只使用本地路由。查询时有域名和来源 IP，没有代理用户、入站或目标端口。域名被明确拒绝时，Mio 在访问缓存或上游前返回 `NXDOMAIN`。收到响应后还会复核查询域名及答案中的 A、AAAA 和 CNAME 目标。任一目标被拒绝时，整条响应返回 `NXDOMAIN`。

### cache

参阅[内存缓存、预取和乐观缓存](cache.md)。重启后恢复缓存需另行启用 [`state.store-dns`](../state.md#store-dns)。

[完整 DNS 示例](../../../configs/dns.yaml) · [用 dig 验证拒绝规则](../../getting-started.md#独立-dns)
