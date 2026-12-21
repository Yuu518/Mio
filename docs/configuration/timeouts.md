# 超时

[配置](index.md) / `timeouts`

## 结构

以下为默认值。各项范围为 `1ms` 到 `24h`，修改后需要重启。

```yaml
timeouts:
  handshake: 8s
  tcp-idle: 30m
  udp-idle: 2m
```

## 字段

### handshake

入站握手超时，默认 `8s`。连接目标服务器的时间另外由 [`route.dial-timeout`](route/index.md#dial-timeout) 控制。

### tcp-idle

TCP 双向转发的空闲超时，默认 `30m`。持续传输的连接不会因为总时长达到此值而关闭。

### udp-idle

UDP 会话空闲超时，默认 `2m`。会话关闭时释放目标套接字和排队的回包。Hysteria 2 协议层的 UDP 空闲时限另限制在 2 秒到 10 分钟内。

## 固定等待时间

TCP 一侧正常结束发送后，Mio 最多等待 30 秒让另一方向完成传输。

收到退出信号后，Mio 最多等待 15 秒关闭会话、写入计量和 DNS 缓存、关闭数据库。超时会返回错误，命令行进程可能在最后一批计量写入前退出。随附的 [systemd 单元和 Docker Compose 配置](../linux.md#异常恢复与日志)均预留 60 秒供进程退出。
