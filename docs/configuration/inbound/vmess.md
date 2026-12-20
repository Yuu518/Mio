# VMess

[配置](../index.md) / [入站](index.md) / `vmess`

`vmess` 使用 AEAD 和 UUID 认证。下例使用 gRPC 和 TLS。

## 结构

```yaml
inbounds:
  - name: local-vmess
    type: vmess
    listen: "127.0.0.1"
    port: 9443
    certificate: tls/fullchain.pem
    private-key: tls/privkey.pem
    uuid-file: secrets/vmess
    transport:
      type: grpc
      service-name: mio
```

## 共享字段

[监听](../shared/listen.md) · [用户与限速](../shared/user.md) · [TLS](../shared/tls.md) · [传输](../shared/transport.md) · [多路复用](../shared/multiplex.md)

## 字段

### uuid

**必填。** 用户 UUID，也可用 `uuid-file` 读取。每个用户使用不同的 UUID。

### transport

省略时使用 TCP。选择 [gRPC](../shared/transport.md#service-name) 时，客户端与服务端都要使用同一个服务名，示例中为 `mio`。

### certificate 和 private-key

可选。需要 TLS 时同时设置证书链和私钥。也可使用 [Unix 套接字](../shared/listen.md#listen-unix)接收反向代理转发的连接。
