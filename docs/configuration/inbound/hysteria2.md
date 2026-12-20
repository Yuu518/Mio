# Hysteria 2

[配置](../index.md) / [入站](index.md) / `hysteria2`

`hysteria2` 通过 QUIC 转发 TCP 和 UDP，只需为入站开放 UDP 端口。协议版本由 `type` 确定。

## 结构

```yaml
inbounds:
  - name: local-hysteria2
    type: hysteria2
    listen: "127.0.0.1"
    port: 9446
    certificate: tls/fullchain.pem
    private-key: tls/privkey.pem
    password-file: secrets/hysteria2
```

## 共享字段

[监听](../shared/listen.md) · [用户与限速](../shared/user.md) · [TLS](../shared/tls.md) · [QUIC](../shared/transport.md#quic)

## 字段

### password

**必填。** 用户密码，也可用 `password-file` 读取。

### certificate 和 private-key

**必填。** 指向 TLS 证书链和私钥。

### bandwidth

`upload` 和 `download` 分别是客户端上传、下载的固定带宽。默认均为 `0`，表示不指定固定值。非零值需要带单位且能换算为整数 Mbps。每用户限速另用 [`rate-limit`](../shared/user.md#rate-limit)。

### obfs

省略或设置 `type: none` 时关闭混淆。`type: salamander` 要求同时指定 `password-file`，文件中写入至少 4 字节的单行混淆密码。客户端也需要同样的混淆设置。

### transport

可省略。调整并发流数、空闲时间或接收窗口时使用 [QUIC 字段](../shared/transport.md#quic)。

## 固定带宽与 Salamander

```yaml
inbounds:
  - name: hy2
    type: hysteria2
    listen: 127.0.0.1
    port: 9446
    certificate: tls/fullchain.pem
    private-key: tls/privkey.pem
    password-file: secrets/hysteria2
    bandwidth:
      upload: 100Mbps
      download: 500Mbps
    obfs:
      type: salamander
      password-file: secrets/hysteria2-obfs
```

在原路径替换 TLS 证书和私钥后自动生效。修改本地用户密码、QUIC 窗口、固定带宽或混淆参数需要重启。
