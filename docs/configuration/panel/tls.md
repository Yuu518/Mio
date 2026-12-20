# 面板证书

[配置](../index.md) / [XBoard](index.md) / `node-tls`

面板公共证书写入 `node-tls`。单个节点可用 `nodes[].tls` 完整替换这组设置。手动创建的本地入站使用[另一组 TLS 字段](../shared/tls.md)。

## 结构

以下片段放在面板条目内。默认使用本机文件，路径由管理员指定。

```yaml
node-tls:
  allowed-cert-modes: [file]
  cert-file: tls/fullchain.pem
  key-file: tls/privkey.pem
```

## 字段

### allowed-cert-modes

默认仅允许 `file`。面板选择的其他签发方式需要显式加入列表。

| 模式 | 用途 | 需要的本地设置 |
| --- | --- | --- |
| `file` | 读取本机 PEM 证书链和私钥 | `cert-file`、`key-file` |
| `content` | 使用面板下发的证书内容，检查配对、有效期和域名 | 可用 `allowed-domains` 限制域名 |
| `self` | 生成自签证书，客户端需信任该证书 | 允许的域名、独立加密密钥 |
| `http` | ACME HTTP-01 | 允许的域名、独立加密密钥、同意条款、验证端口 |
| `dns` | ACME DNS-01，当前支持 Cloudflare | 允许的域名、独立加密密钥、同意条款、DNS 区域和令牌文件 |

### cert-file 和 key-file

分别指定 PEM 证书链和私钥文件。面板不能要求 Mio 读取任意本机私钥路径。

### ech-key-file

可选。指向 X25519 `ECH KEYS` PEM 文件。面板启用 ECH 后，优先使用本地文件。没有指定文件时需要面板提供内联密钥。

### allowed-domains

域名列表，精确匹配。使用 `self`、`http` 或 `dns` 时，必须列出目标域名，并配置 [`snapshot.encryption-key-file`](sync.md#encryption-key-file)。

### agree-terms

默认 `false`。同意证书机构条款后设为 `true` 才能使用 ACME。

### http-port

HTTP-01 的本地验证端口，必须明确指定。如果面板也指定端口，两者必须一致。

### dns-zone 和 dns-token-file

DNS-01 使用的 Cloudflare 区域及本地 API 令牌文件。证书域名必须等于该区域或是其子域。Mio 不会把面板变量写入进程环境。

## 自签证书示例

```yaml
snapshot:
  encryption-key-file: secrets/panel-state-key
node-tls:
  allowed-cert-modes: [self]
  allowed-domains: [node.example.org]
```

自签证书和 ACME 身份加密保存在[状态库](../state.md)。ACME 后台签发期间继续使用有效证书，首次签发成功后在下一轮同步加载。公开证书签发尚未完成实网验证。
