# Snell

[配置](../index.md) / [入站](index.md) / `snell`

Snell 支持 v5 和 v6。先选择与客户端一致的版本，再决定每个用户使用独立 PSK 还是共享 PSK。

## 结构

单用户可直接填写 `psk` 或 `psk-file`。

```yaml
inbounds:
  - name: snell
    type: snell
    listen: 127.0.0.1
    port: 9444
    version: 6
    mode: default
    psk-file: secrets/snell
```

## 共享字段

[监听](../shared/listen.md) · [用户与限速](../shared/user.md)

## UDP 转发

v5 和 v6 默认在同一端口监听 TCP 和 UDP。普通 UDP 流量继续通过 TCP 隧道转发。客户端使用 QUIC Proxy Mode 时，Mio 在 UDP 端口接收经过认证的首包，再转发该会话的后续 QUIC 数据报。两条路径共用用户凭据、路由、限速和流量计量。

v6 入站兼容 v5 的 QUIC Proxy Mode 报文。标准 Snell v6 客户端不会自动启用此模式，`mode` 仅控制 v6 的流量整形。

使用 QUIC Proxy Mode 时，防火墙和端口映射需同时放行同一端口的 TCP 和 UDP。设为 `network: [tcp]` 时仅监听 TCP 并禁用两种 UDP 转发。设为 `network: [udp]` 时仍保留 TCP 监听供 UDP 隧道使用，只允许访问 UDP 目标。

## 字段

### version

**必填。** 取值 `5` 或 `6`，每个入站独立选择。XBoard 节点使用面板下发的版本。

### obfs.type

仅 v5。可选 `none`、`http` 或 `tls`，默认 `none`。这里的 `tls` 表示 Snell 混淆，无需填写证书和私钥。

### mode

仅 v6。可选 `default` 或 `unshaped`，默认 `default`。

### auth

直接在入站中填写单用户 PSK 时默认 `single-psk`。使用 `users` 列表时必须明确指定认证方式。

| 值 | 入站配置 | 用户凭据 |
| --- | --- | --- |
| `single-psk` | 仅一名用户 | `psk` 或 `psk-file` |
| `per-user-psk` | 每人独立 PSK | `psk` 或 `psk-file` |
| `userkey` | 必填 `shared-psk-file` | `userkey` 或 `userkey-file` |

### psk

预共享密钥。v6 的单用户、独立用户及共享 PSK 均使用 12 到 255 字节的值。XBoard 下发每用户独立 PSK。

### shared-psk-file

仅 `auth: userkey` 使用。文件存放所有用户共用的单行 PSK。每个用户还需要自己的 UserKey，最多 255 字节。

## 独立 PSK

以下 v5 示例启用 HTTP 混淆。删除某一项即可撤销对应用户的授权。

```yaml
inbounds:
  - name: snell-v5
    type: snell
    listen: 127.0.0.1
    port: 9445
    version: 5
    obfs:
      type: http
    auth: per-user-psk
    users:
      - name: alice
        psk-file: secrets/snell-alice
      - name: bob
        psk-file: secrets/snell-bob
```

## 共享 PSK

```yaml
inbounds:
  - name: snell-v6
    type: snell
    listen: 127.0.0.1
    port: 9446
    version: 6
    mode: unshaped
    auth: userkey
    shared-psk-file: secrets/snell-shared
    users:
      - name: alice
        userkey-file: secrets/userkey-alice
      - name: bob
        userkey-file: secrets/userkey-bob
```
