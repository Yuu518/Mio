# HTTP

[配置](../index.md) / [入站](index.md) / `http`

`http` 接收普通 HTTP 代理请求和 CONNECT 请求。客户端连接代理的地址为 `127.0.0.1:8080`。

## 结构

下例只监听本机，允许匿名访问。需要认证时，在入站下同时填写 `username` 和 `password`，或配置 [`users` 列表](../shared/user.md#多用户结构)。

```yaml
inbounds:
  - name: local-http
    type: http
    listen: "127.0.0.1"
    port: 8080
    network: [tcp]
```

## 共享字段

[监听](../shared/listen.md) · [用户与限速](../shared/user.md) · [TLS](../shared/tls.md)

## 字段

### username

启用认证时必填。用户名，也可用 `username-file` 读取。

### password

启用认证时必填。与用户名对应的密码，也可用 `password-file` 读取。

### certificate 和 private-key

可选。两项控制客户端到代理服务器之间的 TLS。通过 CONNECT 访问 HTTPS 站点时，客户端仍会与目标站点协商 TLS。

要在同一端口使用 SOCKS5，参阅 [Mixed](mixed.md)。
