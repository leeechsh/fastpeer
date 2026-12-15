# FastPeer 0.4.0 · 逻辑网络与 IPv4 接口

P0 将拓扑、包收发和设备分开判断。P1 为 C SDK 增加可选的原始 IPv4 接口。未注册回调的应用仍走原生 TUN、utun 或 Wintun。P3 提供 [无 TUN 应用接入](no-tun.zh-CN.md)。桌面客户端和 Linux 终端界面默认使用 TUN，操作员可以切换到本机 SOCKS5。Android 的 TUN 接入方式保持原样。

## 状态

在客户端所属线程调用 `fastp2p_client_ip_state(client, &addr)`。返回值为下列标志的按位或，`addr` 为主机字节序的逻辑 IPv4 地址。可以传入 NULL 忽略地址。

| 状态位 | 含义 |
| --- | --- |
| `FASTP2P_NETWORK_READY` | 客户端已运行，已取得本机组网地址和对端拓扑。可在登录和策略允许时请求或续期授权 |
| `FASTP2P_IP_READY` | 逻辑网络可用，且原生网卡或宿主回调已接入。链路仍须单独验证 |
| `FASTP2P_TUN_ACTIVE` | 系统网卡句柄有效。Android 在启动前附加的描述符也可以置此位 |

例如，TUN 故障等待重建时，第一位置位，第二、三位清零。使用回调时，前两位可以同时置位，第三位为零。退出组网或停止运行后，逻辑网络未就绪，地址返回零。网关登录与业务可达性各自独立，不能从这些标志推断对端可达。托盘原有 localIP 仍只在系统网卡有效时提供。

## 接入方式

1. 使用现有 C SDK 创建客户端，提供有效的组网配置或等待网关下发。注册回调本身不会授权入网或分配地址。
2. 在启动前调用 `fastp2p_client_set_ip_io(client, read_ip, write_ip, user)`。必须同时提供两个回调。传入两个 NULL 恢复默认 TUN。运行时切换返回 `FASTP2P_ESTATE`。回调和 Android 附加的 TUN 互斥。
3. 正常调用 `fastp2p_client_start` 和 `fastp2p_client_step`。宿主应在有待发包时及时驱动 step，回调没有专用线程或可轮询文件描述符。每轮最多读取 128 个包，沿用站点背压和重连缓存。
4. 回调绑定跟随客户端跨越配置热更新和停止后重启。旧拓扑的待发缓存不会移入新拓扑。停止并解除绑定或销毁客户端后再释放宿主上下文。

| 回调 | 数据方向与返回值 |
| --- | --- |
| `int read_ip(void *user, uint8_t *buf, size_t capacity)` | 宿主向 FastPeer 提交一个 IPv4 包，返回实际长度。无数据返回 0，负值或超出容量结束本轮读取并记入丢弃统计。不得越界写入 |
| `int write_ip(void *user, const uint8_t *buf, size_t length)` | FastPeer 向宿主交付一个通过校验的 IPv4 包。接受返回 0，拒绝返回非零并丢弃。需异步处理时须自行复制 |

两种回调均在 step 线程同步执行，不能阻塞、保存借用指针或重入客户端。包从 IPv4 头开始，当前 MTU 为 1280 字节。不要附加以太网头、utun 地址族或 QUIC 帧头。宿主负责自己的队列、路由和 DNS。SDK 提供原始包接口。P3 的应用适配代码仅编入 CLI。

## P2 · 转发边界

| 模块 | 负责的工作 |
| --- | --- |
| [ip_port.c](../src/ip_port.c) | 适配系统网卡和宿主回调，处理描述符及读写错误。系统网卡连续三次不可恢复读错才请求重建。宿主回调错误不会触发重建 |
| [fp_network.c](../core/network/fp_network.c) | 构建和查询路由表，检查 IPv4 地址归属，处理中心转发、TTL、校验和、TCP MSS、排队和重放，依据可用候选选择路径 |
| [client.c](../src/client.c) | 处理身份、授权、隧道状态、探测与唤醒，提供单调时间、背压及可用路径，执行加密发送和本地交付 |
| [sdwan.h](../src/sdwan.h) | `fp_sdwan` 持有当前拓扑的路由表、队列、对端及平台字段。平台实现仍负责系统路由、网卡和 DNS |

[内部 C 接口](../core/network/fp_network.h) 不依赖客户端实例、系统网卡、JSON、密码库或系统时钟。它复用 `core/path` 的路径优先级，时间单位为单调纳秒。应用仍通过 P1 的公开 SDK 接入。

### 收发与信任边界

- 本地包通过 `fp_net_inspect` 校验 IPv4 头、总长度、单播地址、源地址归属和目标对端。宿主无法指定远端身份。路由表按前缀长度降序构造，新增、跳过或恢复路由会清除查找缓存。
- 原生隧道的包要核对入站对端。仅中心节点可以在不同对端之间转发，转发前递减 TTL 并重算 IP 头校验和。授权节点中继和私有站点接收的包必须发往本地，还要通过原有会话及地址授权检查。
- 发送时优先采用验证有效的直连，其次为节点中继，再次为私有站点。无可用候选时，保留原生隧道的兼容回退和等待授权逻辑。客户端只在实际入队成功后记录发送统计，入站路径字节、本地成功交付及系统 TUN 写入各自计数。

### 缓存与重放

每个拓扑最多暂存 64 个本地包。建链初期每个对端最多 20 个、保留 5 秒，平时最多 8 个、保留 1.5 秒。每轮重放先检查超时和地址归属，再由客户端检查当前授权、背压和可用路径。目的地址改归其他对端时丢弃旧包。同一轮内某个对端等待时，其后续缓存包继续排队，其他对端可继续发送。退出登录或替换拓扑会清除旧队列中的明文。

## 回归测试

从仓库根目录单独构建纯 C 转发模块及原有路径模块即可运行路由、缓存、中心转发和选路测试。

```sh
cmake -S core/network -B build/network -DBUILD_TESTING=ON
cmake --build build/network
ctest --test-dir build/network --output-on-failure
```

`ctest --test-dir build --output-on-failure` 包含仅链接公开 SDK 的 `ip-sdk`，以及本地原生构建的 `ip-io`。后者覆盖错误恢复、来源和目的检查、回调拒收、状态切换与热更新。

在自建网关源码目录运行已有的回环互操作测试。将 `FASTPEER_MESH_TEST` 指向客户端构建目录中的可执行文件。

```sh
export FASTPEER_MESH_TEST=/absolute/path/to/build/test-site-mesh
for mode in native host mixed app; do
  FASTPEER_TEST_IP_IO="$mode" go test -count=1 -v ./internal/relay -run '^TestAutoNativeMesh$' || exit 1
done
```

Unix 的 native 使用数据报套接字对模拟网卡端点，host 在两端用内存队列，mixed 只有发送端使用内存队列。app 使用本机 UDP 端口转发和模拟网卡对端。测试通过本地网关和私有站点实际收发，使用受控的隧道和验证时效驱动直连与节点路径切换。生产环境中的打洞成功率和 TCP 连续性需要另外实测。
