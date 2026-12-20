# SOCKS

[配置](../index.md) / [入站](index.md) / `socks`

`socks` 只接受 SOCKS5。客户端先连接 TCP 端口协商认证方式，再发起 CONNECT 或 UDP ASSOCIATE。

## 结构

下例只监听本机，允许匿名访问。需要认证时，在入站下同时填写 `username` 和 `password`，或配置 [`users` 列表](../shared/user.md#多用户结构)。

```yaml
inbounds:
  - name: local-socks
    type: socks
    listen: "127.0.0.1"
    port: 1080
```

## 共享字段

[监听](../shared/listen.md) · [用户与限速](../shared/user.md) · [TLS](../shared/tls.md)

## 字段

### username

启用认证时必填。用户名，也可用 `username-file` 读取。

### password

启用认证时必填。与用户名对应的密码，也可用 `password-file` 读取。

两个字段各限 1 到 255 字节。不支持 SOCKS4。

### network

只允许 TCP 目标时设为 `[tcp]`。SOCKS5 的 UDP 转发会为关联分配临时 UDP 端口，客户端需要能访问协商返回的地址和端口。

### certificate 和 private-key

可选。启用后，客户端需支持通过 TLS 连接 SOCKS5 服务器。同一端口还要接收 HTTP 请求时用 [Mixed](mixed.md)。
