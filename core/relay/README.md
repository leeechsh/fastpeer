# FastPeer 私有站点连接（P1–P3）

单线程 C 实现，使用客户端现有的 libcurl multi 循环。CLI 与 SDK 都编译这部分代码，默认不开启连接。没有新线程、辅助进程、第二张网卡或新增第三方依赖。

## 范围

启用后预连一个私有站点，在一条连接上承载多个已授权对端的密文。网关按双向权限下发短期会话，C 客户端对经验证的 IPv4 Mesh 主机路由接入 SDWAN 收发。站点注册和对端可达分开判断。详见[部署前联调与限制](../../docs/site-predeployment.zh-CN.md)。

## 可选配置

仅在隔离实验进程中设置以下环境变量。请勿把私钥内容、会话材料或登录凭据放入变量或 URL。

| 变量 | 内容 |
| --- | --- |
| FASTPEER_SITE_URL | 直连 mTLS 使用 wss://host:27443/v1/relay，同域反代使用 wss://host/fastpeer/。保留尾斜杠，禁用时留空 |
| FASTPEER_SITE_CA | 站点服务端 CA 证书文件路径 |
| FASTPEER_SITE_CERT | 设备专用客户端证书文件路径 |
| FASTPEER_SITE_KEY | 对应私钥文件路径 |

只启用 WSS，要求 TLS 1.3，检查站点证书和主机名。站点登记的名称必须对应本机节点 ID。站点路径固定认证模式，不自动回退。/fastpeer/ 在 WSS 建立后用设备私钥签署本站挑战，设备证书由设备 CA 直接签发，使用 ECDSA P-256 和不带口令的 PEM 密钥。FASTPEER_SITE_CA 此时指向验证反向代理域名的根证书包。设备证书同时用于控制连接的 mTLS，证书、私钥或网关信任配置错误可能导致登录失败。撤销进程环境变量后可恢复原有登录方式。按进程启动时的配置创建连接，不提供配置热更新。当前没有为 WSS 指定独立物理出口，试验时保证站点地址不经业务 TUN。

## 连接与会话

- 每个客户端最多一条站点连接，最多 32 个对端。站点使用独立句柄。发送队列按入队顺序发送，深度达到 240 帧后只接收控制帧，总上限 256 帧。每轮读写各限 64 次。
- 单对端 TUN 正走 S 时，默认队列达到 128 帧暂停读取，降至 64 帧及以下恢复。数据帧连续 20 ms 写不完且没有完整数据帧写出时，高水位减半，最低 32 帧。低水位始终为高水位一半。恢复无阻塞写入后，每积累至少 64 个完整数据帧且经过至少 250 ms，高水位加 8 帧，最多 128 帧。断线重置，已经接纳的帧不因缩窗而丢弃。切回原生路径后解除对 TUN 的限制。多对端不整体暂停，以免阻塞其他直连。持续拥堵仍可能丢包。
- SD-WAN 状态中的 siteHigh、siteLow 和 siteWindowCuts 分别表示当前高水位、低水位和累计缩窗次数。它们反映本机 WSS 写入压力，不读取远程中继队列，也不改变 QUIC 拥塞控制。
- fp_site_queue_stats 相关统计区分当前深度、峰值、高水位触发、队列满、发送条件不满足、加密失败和丢弃。统计范围限本站点连接，不能推算公网丢包率。
- 收到匹配的 8 字节节点 ID 才进入 READY。每 15 秒发送随机 Ping，10 秒内未收到匹配 Pong 则断开。首次重试等待 1 秒，逐次加倍至 32 秒，另加不足 500 毫秒的随机延迟。连接稳定 30 秒后重置退避。
- 通过 fp_site_attach 注册对端。宿主必须保证 fp_peer、专用 fp_crypto 和回调上下文在解绑前有效。每对端的会话需独立生成。连接恢复时沿用同一会话的递增序号，禁止用旧密钥重新从零发送。换会话前先解绑。回调同步执行，载荷只在调用期间有效。
- 站点就绪后按对端交换 32 字节加密挑战和回显。3 秒后重试，验证成功后每 10 秒续验，证据 30 秒到期。fp_site_send 只允许当前选择 S 的对端发送，经过验证的备用 S 可收包。宿主仍须校验内层地址与路由。
- 断线清空队列并只撤销本连接负责的 S 绑定。重连新增代次，重新验证后才可发送。解绑一位对端保留其他对端；如撤权时已有帧部分写出，关闭连接以避免传输残帧。节点 ID 改变会清空全部绑定。

## 复测

在 fastpeer 根目录使用既有依赖前缀完成桌面 CMake 构建，生成 test-native-site 和 test-site-connection。进入同级 gateway 工作树运行：

    go build -o ./fastpeer-relay ./cmd/fastpeer-relay
    FASTPEER_RELAY_BIN="$PWD/fastpeer-relay" \
    FASTPEER_SITE_TEST="$PWD/../fastpeer/build/test-native-site" \
    FASTPEER_CONNECTION_TEST="$PWD/../fastpeer/build/test-site-connection" \
    FASTPEER_SITE_SOAK=1 \
    go test -race -count=1 -v -timeout=90s ./internal/relay -run TestNativeInterop

根据实际构建目录替换两个测试程序路径。不设置 FASTPEER_SITE_SOAK 可跳过 33 秒长连接阶段。测试程序使用独立回环中继和一个 C 进程中的三个临时客户端状态，驱动真实 service_gateway 与 curl_multi_poll，不启动正式服务、NAT 探测或系统 TUN。直连优先由注入的选路事件验证，非真实打洞结果。
