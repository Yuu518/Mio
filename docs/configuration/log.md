# 日志

[配置](index.md) / `log`

## 结构

以下为默认设置。改用文件时，把 `output` 换成文件路径，例如 `data/mio.log`。

```yaml
log:
  level: info
  format: text
  time-zone: local
  output: stderr
  rotation:
    max-size: 16MiB
    interval: 24h
    max-backups: 14
    max-age: 336h
    compress: true
```

## 字段

### format

`text` 或 `json`，默认 `text`，每行一个事件。参阅[文本日志](#文本日志)和 [JSON 日志](#json-日志)。

### time-zone

默认 `local`，跟随服务器时区。用带引号的 UTC 偏移固定时区，例如 `"+0800"`。journald 接收的记录由系统标记时间。

### output

默认 `stderr`。也可填 `stdout` 或文件路径。[相对路径](index.md#工作目录)不受 `-state-dir` 影响。日志不得覆盖配置文件或[状态库](state.md)。不同进程应使用各自的日志文件。

运行时会创建缺少的日志子目录。运行账户需要有创建、重命名和删除文件的权限。写入故障会限频报告到标准错误。

### rotation

仅对文件输出生效。达到大小或时间条件之一就轮转，单条记录不会拆开。

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `max-size` | `16MiB` | 单文件大小阈值，必须大于零 |
| `interval` | `24h` | 轮转周期，至少 `1s` |
| `max-backups` | `14` | 最多保留的归档数量，1 到 10000 |
| `max-age` | `336h` | 最长保留时间，至少 `1s` |
| `compress` | `true` | 在后台使用 gzip 压缩归档 |

### level

默认 `info`，会记录用户、目标域名或 IP 及端口。`user` 在本地入站显示[用户名称](shared/user.md#name)，Mixed 开启认证时显示登录用户名，XBoard 显示数字 ID。需要省略这些访问记录时，在首次运行前设为 `warn`。下表从低到高列出详细程度。

| 值 | 新增内容 |
| --- | --- |
| `off` | 关闭运行日志。命令行配置检查和退出码仍有效 |
| `error` | 影响服务的监听、状态存储等错误 |
| `warn` | 面板同步异常、最终建连失败、队列丢弃汇总。省略访问用户、客户端和目标地址 |
| `info` | 启停、证书更新、面板变化、TCP 逻辑连接和新 UDP 目标的摘要。失败摘要增加用户和目标 |
| `debug` | 入站来源、认证、DNS 查询与缓存、各候选地址、路由、拨号和关闭统计 |

## 文本日志

以下是分别配置 `error`、`warn` 和 `info` 时的输出节选。示例省略日期与时区，同一条失败在不同设置下仍为 `WARN`，运行时只写一条最终结果。

```text
09:29:01.012 ERROR [listener] start failed network=tcp listen=0.0.0.0:9443 reason=address_in_use
09:30:05.366 ERROR [state] checkpoint failed reason=disk_full
```

```text
09:31:00.011 WARN [XBoard] main-8 sync failed reason=http_503
09:31:01.062 WARN [123451] [TCP] main-2 failed (61ms) stage=dial reason=connection_refused attempts=2
```

```text
09:30:00.001 INFO [Mio] started in 128ms
09:30:00.125 INFO [XBoard] main-1 shadowsocks loaded 1250 users
09:31:01.062 WARN [123451] [TCP] main-2 user=42 --> api.example.com:443 match final using direct failed (61ms) stage=dial reason=connection_refused attempts=2
09:32:01.029 INFO [123456] [TCP] main-1 user=42 --> www.example.com:443 match final using direct (29ms)
09:32:02.001 INFO [123457] [TCP] main-2 user=42 --> blocked.example:443 match rule[0] reject (1ms)
09:32:03.004 INFO [123458] [UDP] main-1 user=37 --> 192.0.2.53:53 match final using direct (4ms) session=123450
```

`rule[0]` 对应 `route.rules[0]`，`panel[0]` 对应面板下发的第一条规则，`final` 对应 `route.final`。命中规则集时附加 `rule_set`。主动拒绝属于正常策略结果。UDP 在新目标通过路由复核后记录一次，复用不逐包记录。这一行表示本机已准备发送，不能证明对端已响应。每 5 秒内同节点、同阶段、同原因的连续连接或面板故障保留首条，并汇总其余次数。

## 按连接排查

临时设置 `level: debug`，[检查配置并重启](index.md#生效方式)后复现问题。先从结果行找到连接 ID，再筛选同一 ID 的事件。使用 systemd 时可参考[日志筛选命令](../linux.md#异常恢复与日志)。

下列 `debug` 节选显示 [Happy Eyeballs](route/index.md#concurrent-dial) 的两次拨号。首个地址拒绝连接后，Mio 立即尝试第二个地址，无需等满 300ms。第二次拨号成功，因此只出现一条 `INFO` 成功摘要。用户直接请求 IP 时跳过 DNS。Unix 套接字记录 `transport=unix`，没有可用来源时省略来源地址。

```text
09:32:01.000 DEBUG [123456] [inbound] main-1 shadowsocks connection from 192.0.2.8:51002
09:32:01.001 DEBUG [123456] [auth] authenticated user=42
09:32:01.002 DEBUG [123456] [TCP] destination www.example.com:443
09:32:01.003 DEBUG [123456] [DNS] result (0ms) cache=hit rcode=NOERROR answers=2 ips="[203.0.113.20 203.0.113.21]" ttl_s=46 domain=www.example.com type=A
09:32:01.003 DEBUG [123456] [route] 203.0.113.21 match final using direct
09:32:01.005 DEBUG [123456] [DNS] upstream (2ms) server=0 transport=https rcode=NOERROR answers=0 domain=www.example.com type=AAAA query=q92
09:32:01.010 DEBUG [123456] [dial] failed 203.0.113.20:443 (7ms) attempt=1 reason=connection_refused
09:32:01.010 DEBUG [123456] [dial] connecting 203.0.113.21:443 network=tcp attempt=2 mode=happy_eyeballs
09:32:01.029 DEBUG [123456] [dial] connected 203.0.113.21:443 (19ms) attempt=2 local=192.0.2.9:49160
09:32:01.029 INFO [123456] [TCP] main-1 user=42 --> www.example.com:443 match final using direct (29ms)
09:32:01.211 DEBUG [123456] [TCP] closed (211ms) upload_bytes=824 download_bytes=16384 reason=eof
```

`id` 在进程内唯一，`session` 关联父会话，`query` 关联共享的 DNS 查询和上游结果。缓存状态有 `hit`、`miss`、`shared`、`stale`、`bypass`，分别表示命中、未命中、共享正在执行的查询、返回过期响应、绕过缓存。禁用缓存仍可查看解析过程。系统解析使用 `resolver=system`。并发拨号落选时可见 `reason=winner_selected`。

开启 `debug` 后，`dns.upstream` 的 `reused` 表示是否复用了上游连接，未获得连接信息时省略。可通过 `dns.cooldown` 和 `dns.recovered` 跟踪 DNS 上游的冷却和恢复。容量淘汰事件 `dns.evicted` 的 `reason` 取值为 `capacity`、`memory` 或 `negative`，分别表示条数上限、内存上限或负答配额。

## JSON 日志

`format: json` 下 `msg` 为事件名。`elapsed_ms` 是得出连接结果前的累计耗时，`duration_ms` 为单次操作或整条流的时长。字节数按用户视角区分上传和下载。

```json
{"time":"2026-12-19T09:32:01.029+08:00","level":"INFO","msg":"connection.open","id":"123456","network":"tcp","inbound":"main-1","elapsed_ms":29,"user":42,"destination":"www.example.com:443","rule":"final","outbound":"direct"}
```

## 记录不完整时

文件和控制台日志都通过 2048 条容量的队列异步输出。队列达到四分之三时优先丢弃新调试明细，队列满时丢弃新记录并汇总丢弃数。文件缓冲每 250 毫秒刷新，异常退出可能丢失尚未写入的日志。

修改日志设置后需要重启。调高日志级别不能补录先前的事件，调低级别不会清除已有记录。排障后恢复原级别并重启，分享前检查用户名称、面板用户 ID、节点名和地址。
