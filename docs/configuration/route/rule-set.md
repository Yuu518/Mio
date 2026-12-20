# 规则集

[配置](../index.md) / [路由](index.md) / `rule-sets`

## 结构

复制[本地规则文件](../../../configs/rules/blocked.txt)到工作目录下的 `rules/blocked.txt`。将远程 URL 换成实际地址。只用本地规则时，同时删除 `networks` 的定义和引用。

```yaml
route:
  rule-sets:
    - name: blocked
      type: local
      format: domain-suffix
      path: rules/blocked.txt
    - name: networks
      type: remote
      format: ip-cidr
      url: https://rules.example.org/networks.txt
      update-interval: 24h
  rules:
    - rule-set: [blocked, networks]
      action: reject
```

## 字段

### name

**必填。** 非空且唯一的名称。只加载被规则引用的来源。同一条规则引用多个规则集时，任意一个匹配即可，外层其他条件仍须满足。

### type

**必填。** `local` 读取本地文件，`remote` 下载 HTTPS 内容。本地文件或远程解压后的响应最大 8 MiB。

### format

**必填。** `domain`、`domain-suffix` 和 `ip-cidr` 使用每行一项的文本，忽略空行及以 `#` 开头的行。`yaml` 使用非空的 `rules` 列表。

以下内容单独保存为规则集文件。每项至少写一个[匹配条件](rule.md)。不能包含 `action`、`outbound` 或嵌套的 `rule-set`，处理动作由主配置决定。

```yaml
rules:
  - domain-suffix: [denied.example]
  - ip-cidr: [192.0.2.0/24]
    port: [443]
```

### path

仅 `local` 使用，必填。Mio 每 2 秒检查一次。64 KiB 以内的文件每次核对内容。更大的文件在文件信息未变时每分钟复核内容。

### url

仅 `remote` 使用，必填。必须是 HTTPS URL，不能带用户信息或片段，不跟随重定向。

### update-interval

仅 `remote` 使用。默认 `24h`，至少 `1s`。支持 ETag 和 Last-Modified 条件请求。

## 首次启动与更新

`mio check` 检查引用和本地文件，不发起下载。首次运行没有可用快照时，远程规则必须成功下载。后续更新失败会保留上一版。重启时可从[状态库](../state.md)恢复。新连接和 DNS 查询使用更新后的规则。
