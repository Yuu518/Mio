# 上报与用户策略

[配置](../index.md) / [XBoard](index.md)

## 结构

以下片段放在单个面板条目内。示例保留默认上报项目，让同一面板的用户跨节点共享带宽。

```yaml
report:
  traffic: true
  online-users: true
  online-devices: true
  node-status: true
  node-metrics: true
  machine-status: true
user-policy:
  rate-limit-scope: panel-user
  enforce-device-limit: true
```

## report

### interval

省略时初始为 `1m`，收到面板策略后跟随面板。显式指定 `1s` 到 `24h` 的正时长可固定周期。需要及时释放远端设备名额时，建议上报周期小于 300 秒。

### 上报项目

各开关默认 `true`。实际可用项目取决于面板版本和接口能力。

| 字段 | 上报内容 |
| --- | --- |
| `traffic` | 按节点和用户累计的上传、下载字节数 |
| `online-users` | 在线用户 |
| `online-devices` | 活跃设备信息 |
| `node-status` | 节点状态 |
| `node-metrics` | 节点速率、运行时指标及 API 请求统计 |
| `machine-status` | 机器模式下的机器状态 |

V2 面板的 API 状态显示成功次数和失败次数。每个面板客户端只统计已完成的 HTTP API 请求，本轮上报结果要到下次采样才可见。机器模式下同一机器的节点共享计数，重启 Mio 后从零开始。

上传和下载速率以字节每秒为单位，根据两次采样间写入[流量检查点](../state.md#traffic-checkpoint-interval)的字节量计算。采样间隔过短时，曲线可能滞后。

## user-policy

### rate-limit-scope

| 值 | 限速范围 |
| --- | --- |
| `node-user` | 默认。每个节点分别计算每个用户的带宽 |
| `panel-user` | 同一进程、同一面板条目、相同用户 ID 且限速值相同的节点共享带宽 |

两种模式都按节点分别记账。

### enforce-device-limit

默认 `true`。同一面板条目内，同一用户跨节点使用相同来源 IP 只占一个设备名额。TCP 和 UDP 共用名额。最后一个本机会话关闭后释放本地引用。

不同面板条目独立统计。跨机器的 HTTP 设备计数可能滞后或包含重复 IP，WebSocket 设备列表可以按 IP 去重。

## 流量确认

Mio 先保存待上报批次，再向面板发送。确认方式取决于接口返回的配置格式，与令牌传递方式无关。

| 接口 | 销账条件 | 结果不明时 |
| --- | --- | --- |
| 支持分项回执的 V2 | 流量项成功且流标识、批次序号匹配 | 使用原批次重试。未确认达到 29 天后暂停重试 |
| 旧版 V2 | 单独提交流量，收到 `data: true` | 保留批次并暂停该节点后续计费发送 |
| V1 | 接口明确确认成功 | 同旧版 V2，重启不会自动重发 |

V2 机器模式先通过不含流量的请求确认批量接口。旧面板没有批量接口时按节点上报，机器状态单独提交。

出现未确认批次时，保留当前数据库，按节点、用户和时间段对照面板入账记录。直接删除数据库或恢复旧副本都可能造成漏报或重复计量。
