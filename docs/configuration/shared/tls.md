# TLS 与 REALITY

[配置](../index.md) / [入站](../inbound/index.md)

本地入站直接填写证书和私钥的路径。XBoard 节点使用独立的[证书设置](../panel/tls.md)。

## 结构

```yaml
certificate: tls/fullchain.pem
private-key: tls/privkey.pem
```

## 字段

### certificate

PEM 证书链文件路径。启用 TLS 时与 `private-key` 一同填写。Mio 加载时检查密钥配对和证书有效期。证书链和私钥文件分别最多 1 MiB。

### private-key

与证书配对的 PEM 私钥文件路径。[相对路径](../index.md#工作目录)随 `-D` 解析。在原路径续期时，Mio 每 2 秒检查证书链和私钥。两者不匹配、文件不可读或新证书不在有效期内时，继续使用原证书并重试。换证成功后已有连接保持不变。修改文件路径需要重启。

### ech-key-file

可选。保存 X25519 ECH 密钥的 `ECH KEYS` PEM 文件路径。XHTTP 不支持 ECH。

### alpn

仅 [TUIC](../inbound/tuic.md#alpn) 可配置。其他协议按其传输方式协商。

### reality

仅 [VLESS](../inbound/vless.md) 和 [Trojan](../inbound/trojan.md) 可选。与常规 TLS 字段、mKCP 互斥。

```yaml
inbounds:
  - name: reality-in
    type: vless
    listen: 127.0.0.1
    port: 10443
    uuid-file: secrets/vless
    reality:
      server-name: example.org
      target: example.org:443
      short-id: "0123456789abcdef"
      private-key-file: secrets/reality
```

| 字段 | 说明 |
| --- | --- |
| `server-name` | 必填。客户端使用的服务器域名 |
| `target` | 必填。目标主机和端口，端口不能省略 |
| `short-id` | 与客户端一致的十六进制字符串，长度为偶数，最多 16 个字符 |
| `private-key-file` | 必填。单行 URL 安全 Base64 编码的 32 字节 X25519 私钥 |

面板下发 REALITY 时，还需在 [`reality-targets`](../panel/permissions.md#reality-targets) 中明确授权目标。
