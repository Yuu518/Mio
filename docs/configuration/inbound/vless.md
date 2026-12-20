# VLESS

[配置](../index.md) / [入站](index.md) / `vless`

`vless` 使用 UUID 认证。以下示例使用 TCP 和 TLS。

## 结构

```yaml
inbounds:
  - name: local-vless
    type: vless
    listen: "127.0.0.1"
    port: 9443
    certificate: tls/fullchain.pem
    private-key: tls/privkey.pem
    uuid-file: secrets/vless
```

## 共享字段

[监听](../shared/listen.md) · [用户与限速](../shared/user.md) · [TLS 与 REALITY](../shared/tls.md) · [传输](../shared/transport.md) · [多路复用](../shared/multiplex.md)

## 字段

### uuid

**必填。** 用户 UUID，也可用 `uuid-file` 读取。多用户时每人使用独立的 UUID。

### flow

省略时使用基础模式。使用 TCP 传输时可设为 `xtls-rprx-vision`，客户端需配置相同的值。旧版 flow 不受支持。Vision 的原生 UDP 命令受协议库限制。

### decryption-file

可选。文件中写入完整的单行服务端解密参数。支持 `mlkem768x25519plus` 的 `native`、`xorpub` 和 `random` 模式。面板对应字段为 `decryption`。

### 传输保护

一般需要提供 TLS、[REALITY](../shared/tls.md#reality) 或额外解密参数。XHTTP、mKCP 允许省略这些设置，部署时要另行确认链路保护。

## WebSocket 示例

```yaml
inbounds:
  - name: vless-ws
    type: vless
    listen: 127.0.0.1
    port: 9443
    certificate: tls/fullchain.pem
    private-key: tls/privkey.pem
    transport:
      type: ws
      host: node.example.org
      path: /proxy
    users:
      - name: alice
        uuid-file: secrets/vless-1001
      - name: bob
        uuid-file: secrets/vless-1002
```
