# 用户与限速

[配置](../index.md) / [入站](../inbound/index.md)

## 结构

本地 `http`、`socks` 和 `mixed` 入站省略全部凭据和 `users` 时允许匿名访问。匿名连接共用 `default` 用户，可设置 `limits` 和 `rate-limit`。建议匿名模式只监听回环地址。

单用户直接在入站内填写凭据。需要用户名和密码时必须成对提供，不能留空。下例将上传限制为 10 Mbps，下载限制为 50 Mbps。

```yaml
inbounds:
  - name: local
    type: mixed
    listen: 127.0.0.1
    port: 7890
    username: demo
    password-file: secrets/demo
    rate-limit:
      upload: 10Mbps
      download: 50Mbps
```

## 多用户结构

```yaml
inbounds:
  - name: local
    type: mixed
    listen: 127.0.0.1
    port: 7890
    users:
      - username: alice
        password-file: secrets/alice
        limits:
          max-connections: 32
          max-udp-sessions: 16
        rate-limit:
          upload: 10Mbps
          download: 50Mbps
      - username: bob
        password-file: secrets/bob
```

## 字段

### name

本地用户名称用于[路由](../route/rule.md#user)、日志和流量计量。入站本身的 `name` 仍是入站名称。

| 本地配置 | 用户名称 |
| --- | --- |
| Mixed 开启认证 | 直接使用 `username` 或 `username-file` 的内容，用户项不接受 `name` |
| 其他协议使用 `users` | 每项必填 `name`，例如 [Snell](../inbound/snell.md#独立-psk) 的 `name` 和 `psk` |
| 其他单用户简写或匿名访问 | `default` |

名称区分大小写，同一入站内不能重复。使用非空白字符串，最多 255 字节，不能包含控制字符。纯数字名称需要加引号。不同入站可复用名称，流量独立计量。

Mio 根据名称生成稳定的内部编号。调整用户顺序或只修改密码不会改变计量归属。改名后按新名称计量，需同步更新路由。XBoard 仍使用面板分配的数字 ID。

### users

同一入站的用户列表。使用列表时至少填写一名用户，每项都要提供完整凭据。数量受 [`max-users-per-node`](../limits.md#max-users-per-node) 限制。用户凭据和限额都写在各自的项内。[SS2022](../inbound/shadowsocks.md#多用户结构) 可在列表外另设服务端密钥。

### 凭据

每项凭据选择直接填写或从文件读取。可以把用户名写在 YAML 中，把密码单独放在文件里。认证标识在同一入站内必须唯一。

| 直接填写 | 文件路径 | 内容 |
| --- | --- | --- |
| `username` | `username-file` | 用户名，不能包含冒号 |
| `password` | `password-file` | 密码。Shadowsocks 也可用 `key-file` |
| `uuid` | `uuid-file` | VMess、VLESS 或 TUIC 的 UUID |
| `psk` | `psk-file` | Snell 预共享密钥 |
| `userkey` | `userkey-file` | Snell 共享 PSK 模式的用户密钥 |

凭据是非空单行文本。凭据文件最多 4096 字节，读取时去掉末尾的换行。SOCKS5 和 Mixed 的用户名及密码各限 1 到 255 字节。仅允许运行账户和管理员读取配置和凭据文件。

### limits

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `max-connections` | `0` | 每用户并发连接上限 |
| `max-udp-sessions` | `0` | 每用户并发 UDP 会话上限 |

`0` 表示不单独限制该用户。[全局资源限制](../limits.md)仍然生效。

### rate-limit

`upload` 和 `download` 分别限制客户端上传、下载。每个方向独立设置，省略时不限速。填写正整数加 `Kbps`、`Mbps` 或 `Gbps`。同一用户的连接共享额度。

面板用户由 XBoard 下发，跨节点共享方式见[用户策略](../panel/report.md#user-policy)。
