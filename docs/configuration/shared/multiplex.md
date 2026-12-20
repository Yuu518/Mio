# 多路复用

[配置](../index.md) / [入站](../inbound/index.md)

[VLESS](../inbound/vless.md)、[VMess](../inbound/vmess.md) 和 [Trojan](../inbound/trojan.md) 可通过 `multiplex` 在一条连接中承载多条逻辑流。

## 结构

以下片段放在入站内。客户端需要使用兼容的复用协议。

```yaml
multiplex:
  enabled: true
  protocol: smux
  padding: true
  brutal:
    enabled: false
    upload: 50Mbps
    download: 200Mbps
```

## 字段

### enabled

启用多路复用，默认 `false`。

### protocol

可选 `smux`、`yamux`、`h2mux`。Mio 校验配置中的名称，服务端根据客户端请求识别实际复用协议。

### padding

默认 `false`。设为 `true` 时，服务端会拒绝未启用填充的复用请求。

### brutal

`brutal.enabled` 默认 `false`。启用时还要设置 `multiplex.enabled: true`，同时指定 `brutal.upload` 和 `brutal.download`。两个值都必须能换算为正整数 Mbps，方向以客户端为准。

Brutal 依赖 Linux 内核支持。限制用户总速率请用 [`rate-limit`](user.md#rate-limit)。
