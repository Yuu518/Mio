# Naive

[配置](../index.md) / [入站](index.md) / `naive`

`naive` 在 TLS 上提供 HTTP/1.1 和 HTTP/2 CONNECT，使用 Naive 填充帧。客户端需支持 Naive。

## 结构

```yaml
inbounds:
  - name: local-naive
    type: naive
    listen: "127.0.0.1"
    port: 9443
    network: [tcp]
    certificate: tls/fullchain.pem
    private-key: tls/privkey.pem
    username: demo
    password-file: secrets/naive
```

## 共享字段

[监听](../shared/listen.md) · [用户与限速](../shared/user.md) · [TLS](../shared/tls.md)

## 字段

### username

**必填。** 用户名，也可用 `username-file` 读取。

### password

**必填。** 与用户名对应的密码，也可用 `password-file` 读取。

### certificate 和 private-key

**必填。** 客户端配置的服务器名称应与证书匹配。Mio 协商 `h2` 或 `http/1.1`。

普通 HTTP 代理请使用 [HTTP](http.md)。真实订阅客户端的兼容性仍需验证。
