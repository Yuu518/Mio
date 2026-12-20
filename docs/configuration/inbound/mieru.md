# Mieru

[配置](../index.md) / [入站](index.md) / `mieru`

`mieru` 在固定端口接收客户端连接。下面的示例使用 UDP 传输。

## 结构

```yaml
inbounds:
  - name: local-mieru
    type: mieru
    listen: "127.0.0.1"
    port: 9443
    transport:
      type: udp
    username: demo
    password-file: secrets/mieru
```

## 共享字段

[监听](../shared/listen.md) · [用户与限速](../shared/user.md) · [传输](../shared/transport.md)

## 字段

### username

**必填。** 用户名，也可用 `username-file` 读取。

### password

**必填。** 与用户名对应的密码，也可用 `password-file` 读取。

### transport.type

可选 `tcp` 或 `udp`，默认 `tcp`。`port` 必须非零。该协议不使用本地入站的 TLS 证书字段。

### traffic-pattern

可选。填写 Mieru 编码的流量模式字符串，解析失败时配置检查会报错。

更新用户集合或凭据时 Mio 会重建该监听器，可能影响同一入站的其他连接。
