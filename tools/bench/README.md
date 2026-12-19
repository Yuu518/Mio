# Mio 单机与双机压测

## 单机 Linux 回环

单机工具把 Mio 放在父进程，客户端和回显目标运行在子进程。只监听 127.0.0.1 和 127.0.0.2，使用 TCP 与 UDP 31821、31822。无需开放防火墙端口。测试前确保端口空闲，同一台机器一次运行一个测试。

在项目的 Go 缓存环境中用 `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -trimpath -c -o .build-deps/mio-loop ./tools/bench` 编译。将程序放到 Linux 测试目录并赋予执行权限。以下每组都重新启动进程，结果保存在当前目录。

```sh
set -eu
export GOMAXPROCS=4
for mode in udp mixed mixed-paced mixed-10g; do
    MIO_LOOP_LOAD="$mode" MIO_LOOP_TIME=30s ./mio-loop -test.run='^TestLoopbackLoad$' -test.timeout=125s > "$mode.log"
done
```

| 模式 | 负载 |
| --- | --- |
| `udp` | 20 个 SS2022 AES-128-GCM 账号各自发送 1200 字节，收到原样回包或等待 300 毫秒后发下一包 |
| `mixed` | 16 个 SS2022 账号同时跑 TCP 和 UDP，另 4 个账号跑 Snell 6 TCP。各协议的 TCP 流按上传和下载各半分配 |
| `mixed-paced` | 与混合模式相同，客户端每个 TCP 流按平均约 50 Mbps 的节奏传输 1 MiB 数据块 |
| `mixed-10g` | 每个 TCP 流的目标速率为 500 Mbps，共 20 条流，实际吞吐以输出为准 |

运行时长 `MIO_LOOP_TIME` 接受 1 到 90 秒。纯 UDP 可选 `MIO_UDP_BUDGET`，以每个成功回包分摊的服务端堆分配字节为上限。测试包含握手与初始缓冲分配，较短测试和竞态检测会抬高这个值。用时与吞吐读取 `Load.UDP` 和 `Load.TCP`，TCP 速率合计两个方向，UDP 只统计成功回显的一份载荷。单机回环的三个角色共享 CPU，不能用它推断公网带宽。

每次运行输出一行 JSON 和测试状态。每轮混合负载共用一个 Mio 实例和一个临时数据库。结束后重新打开数据库，按入站和用户比对上下行字节。`Verified` 表示核账一致，连接缺失、回包缺失或核账不一致会导致测试失败。Linux 的 `PeakRSSKiB` 为进程生命周期内的峰值，用独立进程比较不同轮次。

### 区分回显延迟和回包能力

| 环境变量 | 用途 |
| --- | --- |
| `MIO_LOOP_PACKETS=1000` | 纯 UDP 每个账号固定发 1000 包。时限内包数不足会失败，适合比较等量工作下的分配 |
| `MIO_LOOP_SPLIT=1` | 混合模式把 UDP 客户端与回显目标移入第三个进程，减少 TCP 压测端调度对计时的干扰。默认共用客户端进程 |
| `MIO_LOOP_WINDOW=1` | 混合模式每个账号最多同时等待 1 至 4 个 UDP 回包。默认 1，速率受往返时间限制 |
| `MIO_LOOP_PPS=50` | 混合模式每账号每秒计划发 1 至 100 包，按账号错开发送。时间需为整数秒，与窗口选项互斥。每账号最多 32 包在途，结束时检查总包数 |

```sh
MIO_LOOP_TIME=10s MIO_LOOP_LOAD=udp MIO_LOOP_PACKETS=1000 ./mio-loop -test.run='^TestLoopbackLoad$' > fixed.log
MIO_LOOP_TIME=6s MIO_LOOP_LOAD=mixed MIO_LOOP_SPLIT=1 MIO_LOOP_WINDOW=4 ./mio-loop -test.run='^TestLoopbackLoad$' > window.log
MIO_LOOP_TIME=6s MIO_LOOP_LOAD=mixed MIO_LOOP_SPLIT=1 MIO_LOOP_PPS=50 ./mio-loop -test.run='^TestLoopbackLoad$' > paced.log
```

混合测试在回显载荷中加入序号和三个本机时间戳，允许乱序，拒绝重复和错误回包。单包超时为 300 毫秒。每秒成功回包数等于 `Load.UDP.Received / Load.UDP.Seconds`。固定频率模式下，实际发送时间仍受调度影响，计时从客户端调用写入前开始。

`Load.UDP.Echo` 以微秒记录客户端发出到 Mio 读入、到达目标、返回 Mio 写出前、客户端读回四段的平均用时，依次为 `ToMioUS`、`ToTargetUS`、`FromTargetUS`、`FromMioUS`。各段包含进程调度和相邻两侧的处理。整体均值为 `MeanUS`。直方图以 100 微秒分桶，`P99UpperUS` 是 P99 所在桶的上界，达到 500 毫秒时用 0 表示溢出。所有时间戳仅用于本机回环压测。

## 双机环境

运行环境为 Windows amd64 控制端和两台 Linux amd64 测试机。A 运行客户端和目标服务，B 运行 Mio。建议使用同一可用区、同一 VPC 的两台专用测试机。工具会持续占用链路，先确认内网流量计费和机器剩余时间。

## 双机快速开始

解压后从 PowerShell 进入包含 `run.ps1` 的目录。演练只访问本机回环，不登录服务器。它会临时占用 TCP 和 UDP 31821、31822，并在一轮中建立 2000 个 TCP 流。

```powershell
.\run.ps1 -Plan
.\run.ps1 -Smoke
```

两台服务器需要可写的用户目录、SSH、SFTP 和至少 8192 个文件描述符的硬限制。程序临时提高当前会话的软限制，不修改系统配置。无需在服务器安装 Go。两端都能找到 `iperf3` 时会先做 15 秒双向并发测试。缺少时标记 SKIP 并继续执行 Go TCP 直连与转发基线。

| 入站机器 | 来源 | TCP | UDP |
|---|---|---|---|
| A | B 的内网 IPv4 | 31822 | 31822 |
| B | A 的内网 IPv4 | 31821、31823 | 31821 |

只向对端放行测试端口。两台服务器之间的压测只接受不同的 RFC 1918 内网 IPv4。控制和数据回传使用 SSH。GCP IAP 模式下，SSH 入口需允许 Google IAP 地址范围 35.235.240.0/20 访问 22 端口，并有相应的 IAP 登录权限。

### 使用 Google Cloud CLI

需要已授权的 `gcloud.cmd`、Windows OpenSSH 和 PowerShell。把示例里的项目、可用区和两台实例名替换成实际值。检查模式只读取实例信息。

```powershell
.\run-gcp.ps1 -Project my-project -Zone us-central1-b -Client test-2 -Server test-1 -IAP -CheckOnly
.\run-gcp.ps1 -Project my-project -Zone us-central1-b -Client test-2 -Server test-1 -IAP
```

去掉 `-IAP` 时，管理连接使用实例公网地址。有多个网卡时使用第一块网卡，控制程序会确认两个内网地址分别存在于两台机器上。GCP 脚本通过 `gcloud compute ssh` 生成效期为 75 分钟的临时测试 SSH 密钥。根据项目的登录模式，gcloud 可能写入项目 SSH 元数据。私钥只保存在本地当前用户可读的临时目录中，脚本返回时清理。脚本不会自行添加防火墙规则或更改 VM 生命周期。

### 使用已有 OpenSSH 配置

需要已有非交互登录权限和已验证的 SSH 主机密钥。名称可以是 SSH 配置别名或用户名和主机名。两台测试机的私网地址均需使用实际值。

```powershell
.\run.ps1 -Client lab-client -Server lab-server -ClientIP 10.0.0.4 -ServerIP 10.0.0.2
```

## 测量范围

- 预设载荷时长 24 分 40 秒，另计登录、上传、握手、回收、可选 iperf3 和模拟面板验证。控制端最长运行 70 分钟。请保持控制端在线。
- 直连基线和基于 Mio relay 的原生 TCP 转发基线。每个 TCP 流按 1 MiB 分块传送，反向用 1 字节确认。上下行分别测量。报告使用十进制 Gbit/s，排除握手及反向确认字节。计量核对包含这些应用层控制字节。
- 20 个独立用户分别使用 Snell 6、SS2022 AES-128-GCM、VLESS + TLS、VMess + TLS、Trojan + TLS 和 Hysteria 2。另测 Snell 6 单路和 2、4、8、16 档 GOMAXPROCS。超过可用并行度时跳过。该参数控制 Go 并行执行数，未绑定物理核心。
- 测试程序在隔离进程内调用 Mio 的 `app.StartContext`、正式协议适配器和 bbolt。仅允许从 A 访问 A 的指定测试端口，拒绝其他目的地址。每轮使用独立数据库和临时身份，不改动现有服务。测试覆盖核心转发，未运行正式命令行的 YAML 文件轮询。
- 比较 Snell 6 下载时 1 小时间隔（本轮仅关停时提交）和默认 5 秒间隔，各 3 轮交替运行，另测 100 毫秒压力间隔。每轮关停后重新打开状态库，逐用户比对。报告中的 1% 为排查阈值，短测有波动。
- UDP 使用 20 个 SS2022 会话回显 1200 字节，按序号核对，统计往返未确认比例。该值包含超时和迟到，不能直接推断单向网络丢包。
- 每次保持 2000 条 Snell 连接，每 100 条间隔 200 毫秒，全部建立后等待 20 秒再逐条验证，重复 3 次。记录首个目标应答 P99 和收尾后的内存、协程、文件描述符。最后在 B 单独运行模拟 XBoard 的离线补报、快照重试和反复启停测试。
- 演练时每轮缩至 300 毫秒，只有第一轮连接保持仍用 2000 条。演练用于校验控制流程、路由与账目，不作为真实网络成绩。

## 本地结果

默认写入解压目录下的 `results/<UTC时间-随机标识>/`，可通过 `-Results` 指定其他本地目录。每次运行新建目录，不覆盖上次结果。

| 文件 | 内容 |
|---|---|
| `index.html` | 离线图表，显示内存分配速率、Snell 6 建连分段、数据库对照中位数和每轮关闭前后的资源占用，可筛选数据库、并行度和异常阶段。程序异常中断后可用 `./mio-lab.exe -report <结果目录>` 重建。 |
| `events.jsonl` | 每秒两端采样、各阶段结果、逐用户核账数据、可选 iperf3 原始输出和模拟面板结果。逐条写入并同步到磁盘。 |
| `summary.csv` | 每阶段结束后追加一行并同步。OK 表示本阶段执行成功，WARN 需要复查，FAIL 表示失败，SKIP 表示跳过。 |
| `report.md` | 控制程序正常退出或捕获异常时生成的中文汇总，包括数据库 A/B 对比。 |
| `A.log`、`B.log` | 两个远程进程及 SSH 的诊断输出。 |

`hostCPU` 为整机使用率，`cpuSeconds` 为 Linux 进程累计 CPU 秒，`procs` 为当前 GOMAXPROCS，`go` 为协程数，`heap` 和 `rss` 使用字节。网卡速率 `rxBps`、`txBps` 使用字节每秒。重传、网卡丢包和写盘指标为累计量。网络计数包含该主机的其他流量。若 SSH 断开或 VM 提前删除，已落盘记录保留，当前阶段尚未传回的部分无法恢复。重新启动会创建新一轮测试。

### 分析 Snell 6 首轮延迟

在 `hold-1` 至 `hold-3` 的两端 `done` 记录里查看 `Result.Setup`。A 记录从发起连接到 TCP 连通、完成请求及首包写入、收到目标首个应答三个阶段的 P99，分别为 `TCPMS`、`WriteMS`、`ReplyMS`。另按发起顺序每 100 条记录一次完整建连 P99，保留首批数据。B 的 `P99MS` 从进入 Snell 处理函数计到已认证的流回调，包含等待客户端请求的时间。各段分位数不可相加。

两端各自在本进程的建连窗口内按 Go 的 `PauseEnd` 筛选 GC 记录。`GCMS` 为这些周期的累计暂停，`MaxCycleMS` 为单个周期累计暂停的最大值。耗时达到本端 P99 的连接数记为 `Tail`，其中观察到至少一个暂停结束时间落在该连接计时范围内的连接数记为 `TailGC`。只用于判断时间相关性。超过 Go 保留的最近 256 个周期时，`Truncated` 表示记录可能不完整。旧版数据缺少分段时显示横线。

## 从源码构建

在仓库根目录运行以下命令，确保 `.build-deps/` 已被本地 Git 排除。全新构建自动清理本轮生成的依赖与缓存。若仓库已有缓存，保留原目录。

```powershell
.\tools\bench\build.ps1 -OutputFile D:\Mio-bench.zip
```
