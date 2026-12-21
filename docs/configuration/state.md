# 状态库

[配置](index.md) / `state`

Mio 把流量账目、面板状态、证书、远程规则和可选的 DNS 缓存放在同一个 bbolt 文件中。即使省略 `state`，运行时也会使用状态库。

## 结构

```yaml
state:
  path: data/state.db
  traffic-checkpoint-interval: 5s
  store-dns: false
```

## 字段

### path

默认 `state.db`。[Linux 服务](../linux.md#使用-systemd)示例使用 `data/state.db`，以便运行账户写入数据目录。运行多个实例时分别指定状态库。

相对路径按[工作目录](index.md#工作目录)解析。设置 `-state-dir` 后以该目录为根，最终文件必须位于目录内，不能借助符号链接跳转。例如同时设置 `-state-dir data` 和 `path: data/state.db` 会得到 `data/data/state.db`。

### traffic-checkpoint-interval

默认 `5s`，范围 `1ms` 到 `24h`。转发时在内存累计字节数，按节点和内部用户编号定期写入增量。本地编号由[用户名称](shared/user.md#name)决定，XBoard 使用面板用户 ID。写入失败时保留未提交的增量，暂停接纳新流并后台重试。

正常退出会等待计量写入。异常终止可能丢失最后一次成功检查点后的增量。该周期与[面板上报周期](panel/report.md#interval)相互独立。

### store-dns

默认 `false`。设为 `true` 或启用下列对象，需要同时设置 [DNS 上游](dns/index.md#servers)并启用[内存缓存](dns/cache.md#enabled)。

```yaml
state:
  path: data/state.db
  store-dns:
    enabled: true
    flush-interval: 5s
    max-pending-bytes: 8MiB

dns:
  servers:
    - https://1.1.1.1/dns-query
  cache:
    enabled: true
```

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `enabled` | `false` | 是否持久化 DNS 记录 |
| `flush-interval` | `5s` | 异步写入间隔，范围 `1ms` 到 `24h` |
| `max-pending-bytes` | `8MiB` | 待写数据上限，大于 0 且不超过 `1GiB` |

队列满时跳过本次缓存写入，后台分批清理已淘汰或被替换的磁盘记录。重启时按当前上游配置、[缓存容量限制](dns/cache.md#max-entries-和-max-memory)和原到期时间恢复。关闭此项后重启会在后台清理 DNS 记录，不影响面板快照和流量。

## 保存的数据

| 内容 | 删除状态库的影响 |
| --- | --- |
| 流量账目和待确认批次 | 丢失本机未上报数据及[回执状态](panel/report.md#流量确认)，可能影响核账 |
| 节点、用户及凭据格式记录 | 无法从[离线快照](panel/sync.md#snapshot)启动，需要重新同步 |
| 自签证书和 ACME 身份 | 可能需要重新生成或签发，客户端信任关系可能改变 |
| [远程规则集](route/rule-set.md)快照 | 首次启动需重新下载 |
| DNS 记录 | 重新查询上游 |

离线快照和托管证书使用加密存储，不能据此认为整份数据库都已加密。限制状态库、备份和密钥文件的访问权限。备份前正常停服，同时保留配置和关联密钥。仅清理 DNS 记录时请使用 `store-dns` 开关。
