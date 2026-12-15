# FastPeer 0.4.0 · 逻辑网络与 IPv4 接口

P0 将拓扑、包收发和设备分开判断。P1 为 C SDK 增加可选的原始 IPv4 接口。未注册回调的应用仍走原生 TUN、utun 或 Wintun。现有 CLI、托盘、安装脚本及 Android 附加 TUN 的方式保持原样。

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

两种回调均在 step 线程同步执行，不能阻塞、保存借用指针或重入客户端。包从 IPv4 头开始，当前 MTU 为 1280 字节。不要附加以太网头、utun 地址族或 QUIC 帧头。宿主负责自己的队列、路由和 DNS。SDK 不提供 TCP/IP 协议栈、系统透明代理或新的 CLI 开关。

## 转发边界

- [ip_port.c](../src/ip_port.c) 负责适配器读写、描述符和错误处理。仅原生网卡连续三次不可恢复读错才请求重建。回调错误不接触系统网卡。
- [client.c](../src/client.c) 的 `ip_submit_local` 复用源地址归属检查、目的路由、唤醒、缓存和 `sdwan_send`。三级选路仍按验证通过的直连、节点中继、私有站点排列。宿主不能指定远端身份或绕过策略。
- 原生隧道和中继各自校验来路。两者通过 `ip_deliver_local` 交付本地包，中心节点的过境包仍经原有转发分支处理。路径收到字节、成功交付本地和写入系统 TUN 单独统计。
- [fp_sdwan](../src/sdwan.h) 继续存储现有路由、对端和平台字段。独立选路调度器、代理及用户态协议栈尚未在此阶段实现。

## 回归测试

`ctest --test-dir build --output-on-failure` 包含仅链接公开 SDK 的 `ip-sdk`，以及本地原生构建的 `ip-io`。后者覆盖错误恢复、来源和目的检查、回调拒收、状态切换与热更新。

在自建网关源码目录运行已有的回环互操作测试。将 `FASTPEER_MESH_TEST` 指向客户端构建目录中的可执行文件。

```sh
export FASTPEER_MESH_TEST=/absolute/path/to/build/test-site-mesh
for mode in native host mixed; do
  FASTPEER_TEST_IP_IO="$mode" go test -count=1 -v ./internal/relay -run '^TestAutoNativeMesh$' || exit 1
done
```

Unix 的 native 使用数据报套接字对模拟网卡端点，host 在两端用内存队列，mixed 只有发送端使用内存队列。测试通过本地网关和私有站点实际收发，使用受控的隧道和验证时效驱动直连与节点路径切换。生产环境中的打洞成功率和 TCP 连续性需要另外实测。
