# 资源限制

[配置](index.md) / `limits`

顶层 `limits` 约束整个进程。单独限制某个账号时使用[用户限制](shared/user.md#limits)。两者同时生效。

## 结构

```yaml
limits:
  max-handshakes: 128
  max-connections: 2000
  max-streams: 4000
  max-users-per-node: 50000
  max-udp-sessions: 2000
  max-udp-sessions-per-ip: 128
  buffers:
    tcp-relay: 96MiB
    idle: 16MiB
    udp-queue: 16MiB
```

## 字段

上面列出默认值。六个数量上限均为 1 到 1000000 的整数。

### max-handshakes

同时处理的握手数量上限，默认 128。单次握手时限见 [`timeouts.handshake`](timeouts.md#handshake)。

### max-connections

活跃连接上限，默认 2000。一条使用多路复用的客户端连接可以承载多个逻辑流。

### max-streams

全局并发逻辑流上限，默认 4000。UDP 会话也占用流名额。调大此值时，需要一起检查 [`buffers.tcp-relay`](#buffers)。

### max-users-per-node

每个节点或本地入站的用户数量上限，默认 50000。

### max-udp-sessions

默认 2000。分别限制 UDP 会话总数和目标套接字总数。一个会话最多同时连接 32 个目标。即使会话数还有余量，目标套接字也可能已用完。

### max-udp-sessions-per-ip

每个来源 IP 的 UDP 会话上限，默认 128。还可以在用户下单独限制 [`max-udp-sessions`](shared/user.md#limits)。

### buffers

| 字段 | 默认值 | 约束 |
| --- | --- | --- |
| `tcp-relay` | `96MiB` | 活跃 TCP 转发缓冲，至少为 `max-streams × 16 KiB` |
| `idle` | `16MiB` | 空闲复用缓冲，不能超过 `tcp-relay` |
| `udp-queue` | `16MiB` | 所有会话共用的 UDP 回包预算，范围 `64KiB` 到 `16GiB` |

例如 `max-streams: 8192` 至少需要 `128MiB` 的 `tcp-relay`。这些上限只约束对应的缓冲区。协议库、内核套接字、QUIC 窗口和用户表还会占用内存。

## UDP 回包队列

Trojan 等协议直接写回收到的数据报，同一会话的多个目标依次写入。Hysteria 2 由协议层主动读取回包，每个会话最多排队 64 个。两种路径都按下表计入全局预算，用户流量按实际载荷计量。

| 回包长度 | 占用队列预算 |
| --- | --- |
| 1 到 256 字节 | 256 字节 |
| 257 到 1536 字节 | 1536 字节 |
| 超过 1536 字节 | 实际长度 |

等待限速、等候写入和写回期间仍占用预算，处理完毕或关闭会话后归还。预算不足、读取队列已满或内核接收缓冲区溢出时可能丢包。前两档空闲回包缓冲最多共用 `idle` 的八分之一。Shadowsocks 每个关联另有 4 个数据报的输入队列。

[UDP 空闲超时](timeouts.md#udp-idle) · [每用户连接与会话限制](shared/user.md#limits)
