# TUIC

[配置](../index.md) / [入站](index.md) / `tuic`

`tuic` 使用 QUIC 和 TLS 1.3。入站监听 UDP 端口，固定关闭 0-RTT。

## 结构

```yaml
inbounds:
  - name: local-tuic
    type: tuic
    listen: "127.0.0.1"
    port: 9447
    version: 5
    certificate: tls/fullchain.pem
    private-key: tls/privkey.pem
    uuid-file: secrets/tuic-uuid
    password-file: secrets/tuic-password
    alpn: [h3]
    congestion-control: cubic
    heartbeat: 10s
    auth-timeout: 3s
```

## 共享字段

[监听](../shared/listen.md) · [用户与限速](../shared/user.md) · [TLS](../shared/tls.md) · [QUIC](../shared/transport.md#quic)

## 字段

### version

**必填。** 仅支持 `5`。

### uuid 和 password

**均必填。** 每个用户提供一组 UUID 和密码，支持 `uuid-file` 和 `password-file`。修改本地用户或凭据后需要重启 Mio。

### certificate 和 private-key

**必填。** 指向证书链和私钥。

### alpn

TLS 应用层协议列表，默认 `[h3]`。客户端至少要提供一项相同的值。

### congestion-control

拥塞控制算法，可选 `cubic`、`new_reno` 或 `bbr`，默认 `cubic`。

### heartbeat

心跳间隔，默认 `10s`。

### auth-timeout

认证超时，默认 `3s`。两个时长都不能为负，填 `0s` 时采用默认值。
