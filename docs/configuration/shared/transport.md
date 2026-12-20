# 传输

[配置](../index.md) / [入站](../inbound/index.md) / `transport`

`transport` 决定客户端如何连接 Mio。省略整个对象时使用协议的默认传输。限制用户访问 TCP 或 UDP 目标时使用 [`network`](listen.md#network)。

## 结构

以下片段均放在单个入站内，每个入站选择一种传输。

```yaml
transport:
  type: ws
  path: /proxy
  host: node.example.org
```

## 字段

### type

**设置 `transport` 时必填。**

| 值 | 适用入站 | 其他字段 |
| --- | --- | --- |
| `tcp` | 除 Hysteria 2、TUIC 外的本地入站 | 原生 TCP 传输 |
| `udp` | [Mieru](../inbound/mieru.md) | 固定 UDP 端口 |
| `ws` | VLESS、VMess、Trojan、Shadowsocks | `path`、`host` |
| `httpupgrade` | VLESS、VMess、Trojan | `path`、`host` |
| `h2` | VLESS、VMess、Trojan | `path`、`host`、`hosts` |
| `grpc` | VLESS、VMess、Trojan | `service-name` |
| `xhttp` | VLESS、VMess、Trojan | [XHTTP 字段](#xhttp) |
| `mkcp` | VLESS、VMess、Trojan | [mKCP 字段](#mkcp) |
| `quic` | Hysteria 2、TUIC | [QUIC 字段](#quic) |

### path

HTTP 请求路径。非空时以 `/` 开头，不能包含 `?` 或 `#`。例如 `/proxy`。

### host

匹配 HTTP 请求主机。WebSocket、HTTPUpgrade、HTTP/2、XHTTP 可用。TLS 证书和服务器名称另见 [TLS](tls.md)。

### hosts

仅 `h2` 可用。多个允许的主机写成列表，例如 `[a.example.org, b.example.org]`。同时填写 `host` 时合并使用。

### service-name

仅 `grpc` 使用，必填。不能含有 `/`、`?`、`#`。使用单流 Tun，参阅 [VMess 示例](../inbound/vmess.md)。

## XHTTP

支持 HTTP/1.1 和 HTTP/2。需要固定 IP 端口，不支持 ECH 或 Unix 套接字。

```yaml
transport:
  type: xhttp
  path: /split
  host: node.example.org
  mode: auto
  padding-bytes: "100-1000"
  max-buffered-posts: 30
  no-grpc-header: false
  no-sse-header: false
```

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `mode` | `auto` | 可选 `auto`、`packet-up`、`stream-up`、`stream-one` |
| `padding-bytes` | `"100-1000"` | 填充字节数或范围。下限不大于上限，范围为 0 到 16384 |
| `max-buffered-posts` | `30` | 最大缓冲 POST 数，正值上限 256，`0` 使用默认值 |
| `no-grpc-header` | `false` | 省略 gRPC 头 |
| `no-sse-header` | `false` | 省略 SSE 头 |

## mKCP

使用固定 UDP 端口，不能同时使用 REALITY 或 Unix 套接字。

```yaml
transport:
  type: mkcp
  mtu: 1350
  tti: 50
  uplink-capacity: 5
  downlink-capacity: 20
  max-sending-window: 2097152
  cwnd-multiplier: 1
  header:
    type: none
```

| 字段 | 默认值 | 非零值范围或含义 |
| --- | --- | --- |
| `mtu` | `1350` | 576 到 1460 字节 |
| `tti` | `50` | 10 到 100 毫秒 |
| `uplink-capacity`、`downlink-capacity` | `5`、`20` | 1 到 4095，单位 MiB/s |
| `max-sending-window` | `2097152` | 65536 到 67108864 字节，填整数 |
| `cwnd-multiplier` | `1` | 拥塞窗口倍率，1 到 100 |
| `seed` | 空 | 可选，与客户端保持一致 |
| `header.type` | `none` | `none`、`dns`、`dtls`、`srtp`、`utp`、`wechat-video`、`wechat`、`wireguard` |

修改 XHTTP 或 mKCP 的监听参数、本地用户配置后需要重启。在原路径替换 XHTTP 的 TLS 证书和私钥后，新握手自动使用通过验证的证书。

## QUIC

[Hysteria 2](../inbound/hysteria2.md) 和 [TUIC](../inbound/tuic.md) 都使用 UDP。下面是 Hysteria 2 的默认参数。

```yaml
transport:
  type: quic
  max-streams: 128
  max-idle-timeout: 30s
  max-stream-receive-window: 4MiB
  max-connection-receive-window: 10MiB
```

| 字段 | Hysteria 2 | TUIC |
| --- | --- | --- |
| `max-streams` | 每连接 8 到 1048576 条流 | 正整数，默认 128 |
| `max-idle-timeout` | 4 到 120 秒 | 省略时由 QUIC 库决定 |
| `max-stream-receive-window` | 单流窗口至少 16 KiB | 省略时由 QUIC 库决定 |
| `max-connection-receive-window` | 连接窗口不能小于单流窗口，最大 16 GiB | 省略时由 QUIC 库决定 |

QUIC 的每连接流数和[全局流数](../limits.md#max-streams)分别生效。接收窗口不计入 TCP 转发缓冲。
