# Trojan

[配置](../index.md) / [入站](index.md) / `trojan`

`trojan` 使用密码认证，可在同一链路上传输 TCP 流和 UDP 数据报。

## 结构

```yaml
inbounds:
  - name: local-trojan
    type: trojan
    listen: "127.0.0.1"
    port: 9443
    certificate: tls/fullchain.pem
    private-key: tls/privkey.pem
    password-file: secrets/trojan
```

## 共享字段

[监听](../shared/listen.md) · [用户与限速](../shared/user.md) · [TLS 与 REALITY](../shared/tls.md) · [传输](../shared/transport.md) · [多路复用](../shared/multiplex.md)

## 字段

### password

**必填。** 用户密码，也可用 `password-file` 读取。

### certificate 和 private-key

使用 TLS 时必填。也可以移除这两项，改用 [REALITY](../shared/tls.md#reality)。

### listen-unix

可选。下例仅接收来自 Unix 套接字的 WebSocket 连接。需要同时开放端口时，再填写 `listen` 和 `port`。

```yaml
inbounds:
  - name: trojan-ws
    type: trojan
    listen-unix: /run/mio/trojan.sock
    certificate: tls/fullchain.pem
    private-key: tls/privkey.pem
    password-file: secrets/trojan
    transport:
      type: ws
      path: /proxy
```

参阅 [Cloudflare Tunnel 回源示例](../shared/listen.md#unix-套接字和端口监听)。
