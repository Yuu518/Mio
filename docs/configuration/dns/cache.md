# DNS 缓存

[配置](../index.md) / [DNS](index.md) / `cache`

内存缓存按记录 TTL 过期。预取在过期前尝试刷新，乐观缓存允许短期使用已过期的正答。两项均可独立开启。

## 结构

下面列出默认值。启用预取或乐观缓存前，先设置 [`servers`](index.md#servers)。

```yaml
dns:
  cache:
    enabled: true
    max-entries: 65536
    max-memory: 64MiB
    negative-ttl-max: 30s
    prefetch:
      enabled: false
      remaining-ttl-ratio: 0.1
      jitter: 2s
      retry-interval: 30s
    optimistic:
      enabled: false
      max-stale: 5m
      retry-interval: 30s
```

## 字段

### enabled

默认 `true`。启用后，可缓存的同名、同类型、同类别并发查询共享一次请求。最后一名等待者离开时取消前台请求。缓存按到期时间主动清理，并按下列容量限制淘汰记录。

带额外记录的请求等不满足缓存条件的查询会绕过缓存。可在[调试日志](../log.md#按连接排查)中查看 `cache=bypass`。

### max-entries 和 max-memory

默认最多保留 `65536` 条记录，估算内存上限为 `64MiB`。设置 `max-entries: 0` 或 `max-memory: 0MiB` 可分别关闭对应限制。内存估算包括报文、索引开销和额外拨号地址，进程实际内存还受其他对象和运行时影响。

达到任一限制时先清理过期记录，再淘汰处于乐观缓存期的记录和最久未访问的记录。负答单独限制在总预算的五分之一，条数配额至少为 1。超出预算的响应仍可用于本次查询。重启恢复同样遵守容量限制。持久化[待写队列](../state.md#store-dns)有独立的大小限制。

### negative-ttl-max

负答缓存时间上限，默认 `30s`，不能为负。只缓存带 SOA 的 NXDOMAIN 和 NODATA，实际期限还取决于 SOA 的 MINIMUM、SOA TTL 和其他记录的 TTL。不完整的 CNAME 链不进入缓存。设为 `0s` 可关闭负缓存。

### prefetch

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `enabled` | `false` | 命中即将过期的正答时尝试后台刷新 |
| `remaining-ttl-ratio` | `0.1` | 介于 0 和 1 之间，不含两端。正答剩余 TTL 比例不高于此值时触发刷新 |
| `jitter` | `2s` | 刷新前允许的随机延迟，范围 `0s` 到 `1h` |
| `retry-interval` | `30s` | 再次尝试刷新的间隔 |

例如原始 TTL 为 300 秒，比例为 `0.1` 时，剩余 30 秒内的缓存命中会尝试触发后台刷新。没有命中就不会因达到该阈值而主动查询。

### optimistic

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `enabled` | `false` | 允许返回过期正答，并同时后台刷新 |
| `max-stale` | `5m` | 从原 TTL 到期时刻开始计算的额外保留时间 |
| `retry-interval` | `30s` | 再次尝试刷新的间隔 |

返回过期记录时 TTL 为 0。负答、已认证或带签名的响应不参与乐观返回。刷新失败不会延长最终截止时间。两种刷新间隔和 `max-stale` 的范围都是 `1ms` 到 `24h`。

需要重启后继续使用未过期记录时，配置 [DNS 持久化](../state.md#store-dns)。
