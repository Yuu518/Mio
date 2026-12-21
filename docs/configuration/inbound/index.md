# 入站

[配置](../index.md) / `inbounds`

本地入站定义 Mio 在哪里接收连接、使用哪种协议以及允许哪些用户连接。由面板分配的节点写在 [`panels`](../panel/index.md) 中。

## 结构

```yaml
inbounds:
  - name: local
    type: mixed
    listen: 127.0.0.1
    port: 7890
    username: demo
    password-file: secrets/local
```

## 字段

### type

**必填。** 选择协议。下表列出客户端建立连接时使用的默认监听方式。每种协议的页面都包含一份带 `inbounds` 根键的示例。合并多个入站时，只保留一个根键，把各项并列放在同一列表中。

| `type` | 协议 | 默认监听 | 用户凭据 |
| --- | --- | --- | --- |
| `mixed` | [Mixed](mixed.md) | TCP | 可匿名，或使用用户名和密码 |
| `socks` | [SOCKS5](socks.md) | TCP | 可匿名，或使用用户名和密码 |
| `http` | [HTTP](http.md) | TCP | 可匿名，或使用用户名和密码 |
| `shadowsocks` | [Shadowsocks](shadowsocks.md) | TCP、UDP | 密码或 SS2022 密钥 |
| `snell` | [Snell](snell.md) | TCP、UDP | PSK 或 UserKey |
| `vless` | [VLESS](vless.md) | TCP | UUID |
| `vmess` | [VMess](vmess.md) | TCP | UUID |
| `trojan` | [Trojan](trojan.md) | TCP | 密码 |
| `hysteria2` | [Hysteria 2](hysteria2.md) | UDP | 密码 |
| `tuic` | [TUIC](tuic.md) | UDP | UUID 和密码 |
| `anytls` | [AnyTLS](anytls.md) | TCP | 密码 |
| `mieru` | [Mieru](mieru.md) | TCP | 用户名和密码 |
| `naive` | [Naive](naive.md) | TCP | 用户名和密码 |

### name

**必填。** 入站名称用于[路由匹配](../route/rule.md#inbound)、日志和计量。最长 128 字节，不能包含 `/`、`:` 或空字符。不要与其他本地入站、面板或指定节点重名。

### enabled

默认 `true`。设为 `false` 时不启动监听。禁用的条目仍需符合配置结构，名称仍占用。

## 共享字段

| 字段 | 说明 |
| --- | --- |
| [`listen`、`port`、`listen-unix`、`network`](../shared/listen.md) | 绑定地址、端口、套接字和允许访问的目标网络 |
| [`users[].name`、`users`、`limits`、`rate-limit`](../shared/user.md) | 用户凭据、连接数和速率 |
| [`certificate`、`private-key`、`ech-key-file`、`reality`](../shared/tls.md) | TLS 或 REALITY |
| [`transport`](../shared/transport.md) | 客户端到 Mio 的传输方式 |
| [`multiplex`](../shared/multiplex.md) | VLESS、VMess、Trojan 的多路复用 |

示例默认绑定回环地址。改为对外监听前，先替换示例凭据，确认[路由](../route/index.md#final)允许访问哪些目标。
