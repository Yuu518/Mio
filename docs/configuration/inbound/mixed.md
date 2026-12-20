# Mixed

[配置](../index.md) / [入站](index.md) / `mixed`

`mixed` 在一个 TCP 端口上识别 [HTTP](http.md) 和 [SOCKS5](socks.md)。两种协议共用认证设置，流量和限速按用户合并。

## 结构

省略用户名、密码及 `users` 时，HTTP 和 SOCKS5 都允许匿名访问。下例只监听本机。若改为其他地址，所有能连接该端口的客户端都能使用代理。

```yaml
inbounds:
  - name: local-mixed
    type: mixed
    listen: "127.0.0.1"
    port: 7890
```

匿名连接共用 `default` 用户，可在入站下设置 `limits` 和 `rate-limit`。

需要认证时，同时提供用户名和密码。只填一项或将凭据留空会导致配置校验失败。

```yaml
inbounds:
  - name: local-mixed
    type: mixed
    listen: "127.0.0.1"
    port: 7890
    username: demo
    password: "replace-with-your-password"
```

## 共享字段

[监听](../shared/listen.md) · [用户与限速](../shared/user.md) · [TLS](../shared/tls.md)

## 字段

### username

启用认证时必填。路由、日志和计量直接使用 `username` 或 `username-file` 里的用户名。每个用户名在入站内必须唯一，用户项不填写 `name` 或 `id`。

### password

启用认证时必填。与用户名对应的密码，也可用 `password-file` 读取。

用户名与密码各限 1 到 255 字节。需要多个账号时改用 [`users` 列表](../shared/user.md#多用户结构)。列表不能为空，每项都需要用户名和密码。

### network

只允许访问 TCP 目标时，设置 `network: [tcp]`。允许 UDP 时，SOCKS5 客户端通过 UDP ASSOCIATE 协商[单独的 UDP 中继端口](socks.md#network)。

### certificate 和 private-key

可选。配置后，HTTP 和 SOCKS5 客户端都必须先与 Mio 建立 TLS 连接。

## 验证

按[本地代理示例](../../getting-started.md#本地代理)分别发起一次普通 HTTP 请求和一次 SOCKS5 请求。访问 HTTPS 站点时，HTTP 代理还支持 CONNECT 隧道。
