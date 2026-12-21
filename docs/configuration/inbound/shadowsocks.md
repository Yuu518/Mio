# Shadowsocks

[配置](../index.md) / [入站](index.md) / `shadowsocks`

个人使用 SS2022 时，客户端和服务端共用一把密钥。需要分别计量、限速或撤销用户时，使用[多用户结构](#多用户结构)。

## 结构

在工作目录生成单用户密钥。请使用新文件名，以免覆盖现有密钥。

```sh
umask 077
mkdir -p secrets
openssl rand -base64 16 > secrets/ss2022-single
```

```yaml
inbounds:
  - name: ss-personal
    type: shadowsocks
    listen: "127.0.0.1"
    port: 8388
    cipher: 2022-blake3-aes-128-gcm
    password-file: secrets/ss2022-single
```

客户端选择相同的 `cipher`，密码填文件中的 Base64 文本。需要远程访问时调整[监听地址](../shared/listen.md#listen)，并检查[默认路由](../route/index.md#final)。

## 多用户结构

SS2022 多用户模式仅支持 AES-128-GCM 和 AES-256-GCM，不支持 ChaCha20。

下例需要三把独立密钥，分别保存到对应文件。用户 `alice` 的客户端密码由 `ss2022-server` 和 `ss2022-alice` 两个文件的内容用英文冒号拼接而成，格式为 `服务端密钥:用户密钥`。

```yaml
inbounds:
  - name: ss-shared
    type: shadowsocks
    listen: "127.0.0.1"
    port: 8389
    cipher: 2022-blake3-aes-128-gcm
    server-key-file: secrets/ss2022-server
    users:
      - name: alice
        password-file: secrets/ss2022-alice
      - name: bob
        password-file: secrets/ss2022-bob
```

## 共享字段

[监听](../shared/listen.md) · [用户与限速](../shared/user.md) · [WebSocket](../shared/transport.md#type)

## 字段

### cipher

**必填。** SS2022 使用标准 Base64 编码的随机字节。表内长度指编码前的字节数，每一把密钥都要满足对应长度。

| 值 | 密码或密钥 |
| --- | --- |
| `2022-blake3-aes-128-gcm` | 16 字节，使用 `openssl rand -base64 16` |
| `2022-blake3-aes-256-gcm` | 32 字节，使用 `openssl rand -base64 32` |
| `aes-128-gcm`、`aes-192-gcm`、`aes-256-gcm` | 传统 AEAD 密码 |
| `chacha20-ietf-poly1305`、`xchacha20-ietf-poly1305` | 传统 AEAD 密码 |

### password

单用户密码或密钥，可改用 `password-file` 从文件读取。两者只选一个。使用 `users` 时，每个用户在列表内单独设置。

### server-key-file

只适用于 SS2022。配置多个用户时必须指定服务端密钥，也可以在 `users` 同级用 `password` 直接填写该密钥。传统 AEAD 仅需每用户密码。

| SS2022 配置 | 客户端密码 |
| --- | --- |
| 单用户，或 `users` 仅一项且无服务端密钥 | 用户密钥 |
| 提供服务端密钥，即使 `users` 只剩一项 | `服务端密钥:用户密钥` |

### network

默认开放原生 TCP 和 UDP。`[tcp]` 或 `[udp]` 会同时限制目标网络和对应的原生监听。SS2022 释放 UDP 关联后仍保留 2 分钟的协议会话状态，用于识别重复报文。

### transport

内置 WebSocket 用 `transport.type: ws`，可设置 `path`、`host` 及入站的 [TLS 字段](../shared/tls.md)。客户端使用 v2ray-plugin 时关闭插件复用，例如 `mode=websocket;path=/ws;mux=0`。UDP 仍使用原生端口。

### plugin

可选。外部 SIP003 插件由管理员安装，不能与内置 WebSocket 或入站 TLS 同时使用。以下片段放在入站下。

```yaml
plugin:
  name: obfs
  path: /usr/local/bin/obfs-server
  options: obfs=tls
```

| 字段 | 说明 |
| --- | --- |
| `name` | 必填。插件名称。`kcptun` 需要 `network: [tcp]` |
| `path` | 必填。已有程序的路径。未指定 `-D` 时使用绝对路径 |
| `options` | 传给插件的选项字符串 |
| `args` | 可选。参数列表，`{listen}` 和 `{target}` 分别替换为公开地址和 Mio 的回环地址 |

插件监听固定端口，再转发到 Mio 的回环 TCP 端口。Mio 看到的是回环来源，无法区分客户端设备 IP。插件退出后按 1 秒至 1 分钟的退避间隔重启。同端口替换插件需重启 Mio。面板授权见 [`plugins`](../panel/permissions.md#plugins)。
