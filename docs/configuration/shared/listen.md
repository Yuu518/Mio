# 监听字段

[配置](../index.md) / [入站](../inbound/index.md)

## 结构

以下字段直接写在单个本地入站下。

```yaml
listen: "127.0.0.1"
port: 7890
network: [tcp, udp]
```

## 字段

### listen

**IP 监听必填。** 单个 IPv4 或 IPv6 地址，不含端口、方括号或域名。

| 值 | 监听范围 |
| --- | --- |
| `127.0.0.1` | 本机 IPv4 |
| `"::1"` | 本机 IPv6 |
| `0.0.0.0` | 所有 IPv4 接口 |
| `"::"` | 所有 IPv6 接口，系统支持双栈时也可接收 IPv4 连接 |

### port

**IP 监听必填。** 服务端口使用整数。部署时选择 1 到 65535 的固定端口。启用的本地入站不能重复使用同一组 IP 和端口。HTTP 和 SOCKS5 共用端口时使用 [Mixed](../inbound/mixed.md)。

### listen-unix

仅 [Trojan](../inbound/trojan.md) 和 [VMess](../inbound/vmess.md) 支持 Unix 流套接字。仅使用套接字时省略 `listen` 和 `port`，同时填写三项可保留两个入口。XHTTP 和 mKCP 需要固定 IP 端口。

解析后的绝对路径最长 107 字节。父目录必须存在且允许运行账户写入。两个入口共享认证、限速和计量。Unix 连接按回环地址统计，无法区分代理后的设备 IP。

本地入站和 XBoard 节点新建监听时，Mio 会自动清理异常退出后残留的套接字并重新绑定。若路径仍在使用、指向普通文件或符号链接，或无法确认套接字已失效，Mio 会保留原路径并报告绑定失败。

参阅[面板端口与 Unix 回源示例](#unix-套接字和端口监听)。

### network

允许用户访问的**目标网络**列表。可选 `[tcp]`、`[udp]` 或 `[tcp, udp]`，每个值最多出现一次。省略时允许协议支持的全部目标网络。

例如 [Hysteria 2](../inbound/hysteria2.md) 设为 `[tcp]` 后，客户端仍通过 UDP 端口建立 QUIC 连接，只能经该连接访问 TCP 目标。客户端到 Mio 的链路由协议和 [`transport`](transport.md) 决定。

[DNS 监听](../dns/index.md#listener)使用包含端口的地址。[XBoard 节点](../panel/index.md#nodes)默认从面板接收监听参数。

## Unix 套接字和端口监听

在本地入站或 [XBoard 指定节点](../panel/index.md#nodes)中，可以让 Trojan 和 VMess 同时监听端口和 Unix 套接字。下表假设面板没有另外下发套接字。

| 监听方式 | XBoard 指定节点 | 本地入站 |
| --- | --- | --- |
| 仅端口 | 使用面板下发的端口 | 填写 `listen` 和 `port` |
| 仅套接字 | 填写 `listen-unix` | 只填写 `listen-unix` |
| 同时监听 | 填写 `listen-unix` 和 `use-panel-port: true` | 同时填写 `listen`、`port` 和 `listen-unix` |

下面的 `nodes` 片段放在面板条目内。节点 1 和 2 保留端口监听，节点 8 同时开放面板端口和套接字。

```yaml
nodes:
  - id: 1
    protocol: shadowsocks
  - id: 2
    protocol: snell
  - id: 8
    protocol: trojan
    listen-unix: /run/mio/trojan.sock
    use-panel-port: true
    tls:
      cert-file: tls/fullchain.pem
      key-file: tls/privkey.pem
```

使用 [Cloudflare Tunnel 的 Unix 回源](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/routing-to-tunnel/protocols/) 时，将上面的 Trojan 节点配置为 WebSocket 和 TLS，客户端路径与面板保持一致。下面是 `cloudflared` 的本地配置片段，`originServerName` 需匹配证书中的域名。

```yaml
ingress:
  - hostname: proxy.example.org
    service: unix+tls:/run/mio/trojan.sock
    originRequest:
      originServerName: proxy.example.org
  - service: http_status:404
```

仅经 Tunnel 提供服务时，删除 Mio 中的 `use-panel-port: true`。Tunnel 的 `unix:` 和 `unix+tls:` 分别承载 HTTP 和 HTTPS，原生 Trojan TCP 无法直接使用这两种回源。默认 systemd 服务将 `/run/mio` 权限设为 `0700`，`UMask` 为 `0077`。请确保 `cloudflared` 进程有权限进入目录并连接套接字。
