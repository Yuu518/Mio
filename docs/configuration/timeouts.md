# 超时

[配置](index.md) / `timeouts`

## 结构

以下为默认值。各项范围为 `1ms` 到 `24h`，修改后需要重启。

```yaml
timeouts:
  handshake: 8s
  tcp-idle: 30m
  udp-idle: 2m
  half-close: 30s
  shutdown: 15s
```

## 字段

### handshake

入站握手超时，默认 `8s`。连接目标服务器的时间另外由 [`route.dial-timeout`](route/index.md#dial-timeout) 控制。

### tcp-idle

TCP 双向转发的空闲超时，默认 `30m`。持续传输的连接不会因为总时长达到此值而关闭。

### udp-idle

UDP 会话空闲超时，默认 `2m`。会话关闭时释放目标套接字和排队的回包。Hysteria 2 协议层的 UDP 空闲时限另限制在 2 秒到 10 分钟内。

### half-close

TCP 一侧正常结束发送后，等待另一方向完成传输的最长时间，默认 `30s`。

### shutdown

收到退出信号后等待会话结束和清理的时间，默认 `15s`。超时会返回错误，命令行进程可能在最后一批计量写入前退出。增大该值时，应同时为 [systemd](../linux.md#异常恢复与日志) 或容器的停止超时预留余量。
