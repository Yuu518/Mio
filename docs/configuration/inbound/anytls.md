# AnyTLS

[配置](../index.md) / [入站](index.md) / `anytls`

`anytls` 使用 TLS 和密码认证，填充策略由 AnyTLS 协议处理。

## 结构

```yaml
inbounds:
  - name: local-anytls
    type: anytls
    listen: "127.0.0.1"
    port: 9443
    certificate: tls/fullchain.pem
    private-key: tls/privkey.pem
    password-file: secrets/anytls
```

## 共享字段

[监听](../shared/listen.md) · [用户与限速](../shared/user.md) · [TLS](../shared/tls.md)

## 字段

### password

**必填。** 用户密码，也可用 `password-file` 读取。

### certificate 和 private-key

**必填。** 分别指向证书链和私钥文件。

### padding-scheme

可选。省略时使用协议库的默认填充方案。自定义时填写方案文本，多行内容使用 YAML 块字符串。该字段直接接收文本，不读取文件路径。
