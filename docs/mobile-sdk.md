# FastPeer 移动 SDK

移动端和桌面端共用同一套引擎，沿用 fastp2p ABI 1。移动端可以使用中继，不提供节点中继。每个实例由 VPN 宿主的单一线程持有，页面只发控制命令。手机自带的系统 VPN 状态由宿主提供。SDK 不加载桌面更新器。Android 使用 VpnService 的 TUN 副本，iOS 使用 [IPv4 回调](https://github.com/leeechsh/FastWire/blob/main/docs/ip-io.zh-CN.md)，不读取系统私有 fd。

## 构建

在安装完整 Xcode、Ninja、CMake 和 Python 3 的 Apple Silicon Mac 上，从仓库根目录运行以下命令。

~~~sh
d="$PWD/build/ios"
for target in ios-arm64 ios-simulator-arm64; do
    python3 fastwire/scripts/build-deps.py "$target" --work "$d/$target"
done
scripts/build-ios-sdk.sh "$d"
~~~

产物为 FastPeerCore.xcframework，最低 iOS 16。脚本为每种架构链接 C 调用方并检查 Swift 适配代码。扩展需要链接 Security、CoreFoundation、SystemConfiguration。iOS 使用系统选择的出口，不读取 macOS 路由表，不创建 utun，不向路由器申请端口映射。引入 XCFramework 的宿主仍需 Network Extension 权限和签名。

## 构建应用

共享页面在 ui/mobile，构建脚本使用 ui/go.mod 锁定的 NSGo 版本。宿主负责接入码输入、系统 VPN 授权和凭据存储。Go 仅接收快照并发送连接、断开、复制和探测等命令。界面在前台每两秒刷新，按连接代次和路由代次丢弃旧状态。网关在线、VPN 已启用和对端路径分别显示。

Android 普通版为独立的 :mobile 模块，包名 cc.cslee.fastpeer，最低 API 28。准备 JDK 17、Android SDK 36、NDK 30.0.16248370、CMake 3.31.6。设置 ANDROID_HOME、ANDROID_NDK_HOME 和 FASTP2P_DEPS_BASE，最后一项指向含 android-arm64-v8a 和 android-x86_64 的依赖前缀目录。保留原 :app 供旧客户端使用。

~~~sh
(cd ui && go test -race ./mobile)
bash scripts/build-mobile-ui.sh android
(cd android && ./gradlew :mobile:assembleDebug :mobile:assembleDebugAndroidTest :mobile:bundleDebug)
python3 scripts/check-mobile-packages.py android/mobile/build/outputs/apk/debug/mobile-debug.apk android/mobile/build/outputs/bundle/debug/mobile-debug.aab
~~~

iOS 先完成上面的 SDK 构建，再生成界面。主应用链接 FastPeerUI，扩展通过 CORE_SLICE 选择对应平台的 FastPeerCore，避免两个静态 XCFramework 的 module.modulemap 在构建目录重名。以下命令只做本地编译和打包检查。

~~~sh
bash scripts/build-mobile-ui.sh ios
for sdk in iphoneos iphonesimulator; do
    xcodebuild -project ios/FastPeer.xcodeproj -target FastPeer -configuration Debug \
        -sdk "$sdk" ARCHS=arm64 CODE_SIGNING_ALLOWED=NO \
        SYMROOT="$PWD/build/ios/products" OBJROOT="$PWD/build/ios/obj-$sdk" build
    python3 scripts/check-mobile-packages.py "build/ios/products/Debug-$sdk/FastPeer.app"
done
~~~

真机运行需在 Xcode 为 FastPeer 和 PacketTunnel 两个目标选择同一个开发团队，配置 Network Extensions 的 Packet Tunnel 及共享钥匙串权限。项目级 FASTPEER_BUNDLE_ID 默认为 cc.cslee.fastpeer，可改为团队可签名的 ID。扩展 ID 和共享组随之派生。未签名包不能直接安装到 iPhone。

## 每次连接重新授权路由

- 网关须支持按会话重发路由。移动端显式声明 volatileRoutes。网关在设备获准进入组网后为新会话重发当前拓扑，即使配置版本没变。旧网关可能跳过重发，手机将等不到路由。不要依赖本地缓存绕过审批。
- 宿主在 start 前设置身份并调用 fastp2p_client_enable_mobile_vpn。新配置只接受对端 IPv4 主机路由，排除子网、全局出口、DNS 和应用转发。安装时检查非空且至多 32 条 /32 路由。没有获准对端时不会启动全局 VPN。
- 以 fastp2p_client_route_epoch 识别安装任务。只有系统成功安装且代次仍匹配才调用 fastp2p_client_confirm_routes 确认成功，允许收发 IP 并回复网关。失败时报告失败，撤销时移除系统路由。iOS 首连等待上限 45 秒，超时可在审批后重试。
- Android VpnService 仅接管其他应用到获准对端的流量。iOS 由 PacketTunnelProvider 负责设置系统路由，扩展独立于界面运行。普通版不请求 Root，不启动桌面防火墙助手或自更新器。

## 身份与诊断

- 创建实例后，在 start 前调用 fastp2p_client_set_enrollment_seed。传入 32 字节随机 Ed25519 种子，调用后清理原始缓冲区。注入成功后只使用该密钥，核心不会再尝试读写 .relay-id。更换账号时销毁旧实例并加载对应身份。
- Android 在已有的 Keystore 加密记录中按配置来源隔离。该来源摘要包含网关身份和凭据，凭据轮换会切换身份，可能需要重新审批。iOS 的 EnrollmentIdentity 使用宿主提供的稳定网关和账户标识，使用共享访问组、本机专属且首次解锁后可用的 Keychain 条目。读取错误时终止启动。
- fastp2p_client_snapshot 返回 schema 1 的 UTF-8 JSON。先查询长度或预分配，遇到 ELIMIT 按 needed 扩容重试。仅在 owner 上按需调用。连接代次和系统 VPN 状态由宿主补充。快照含内网元数据，仅供应用内使用。
- gatewayOnline 表示网关登录。relayEnrollment 表示中继准入证明进度，unknown 表示没有证据，不能当作已审批。networkReady、ipReady、tunActive 分别代表拓扑、IP 适配器及核心持有的 TUN。routes 排除本地及跳过的路由。安装路由前宿主还应检查授权和冲突。peers 提供路径、流量及有样本时的 RTT。fastp2p_client_probe_peer 只探测已有直连。
- SDK 测试只链接公开库。网关隔离测试 TestAutoNativeMesh 配合 FASTPEER_TEST_IP_IO=host 和 FASTPEER_TEST_HOST_SEED=1 可验证内存密钥、票据续期、撤销恢复和双向传输，同时检查没有落盘身份文件。

## 移动生命周期和资源限制

Android、iOS 的库默认仅消费中继服务。每实例保留 64 个隧道槽，拓扑上限仍为 32 个对端，直接通道与备用通道共用槽位。桌面构建保留原有的 192 个槽位。主机可用 CMake 选项 FASTP2P_MOBILE_PROFILE=ON 构建同一容量的公共库。

1. 创建实例并注入密钥。在 start 前用 fastp2p_client_set_mobile_state 初始化非零路径代次。初始离线也可调用 start，此时不打开网络。只有初始化成功后，才可向回调线程发布实例指针。
2. 所有状态变更串行交付给 owner。切换出口或地址时增大代次，旧代次返回 ESTATE。相同代次的电源状态按交付顺序更新。重复事件不触发重连。ONLINE 丢失或 SUSPENDED 会停用传输、清空待发数据并释放连接，恢复后重新探测和登录。普通版会撤下旧路由，重新获得拓扑后重建 VPN。切换时已有 TCP 会话可能断开，上层需要重试。
3. BACKGROUND 和 LOW_POWER 不断开 VPN。移动空闲等待上限为前台 50 ms、后台 150 ms、省电 250 ms。传输繁忙、探测或建链时缩短等待，并检查 QUIC、网关心跳和重连截止时间。调用者传入更短的等待值会覆盖这些上限。离线时只等待唤醒或超时。
4. fastp2p_client_wake 是唯一可跨线程调用的操作。先发布数据或控制事件再唤醒。通知可合并，唤醒管道跨传输重建保留。停止时先禁止新事件和自动恢复，再由 owner 执行 stop。解绑所有通知源，确保不会再进入 wake 后才能 destroy。新实例要有独立的回调和队列。
5. Android 的 UnderlayNetwork 监听非 VPN 网络及锁屏和省电状态，回调只通知 owner。owner 根据最新网络表选择出口，按地址、接口、网关和网络句柄判断切换。注册失败回退到 2 秒轮询，正常情况下 60 秒复查。系统撤销时清除自动启动和待重启任务。
6. PacketTunnelProvider 将已配置的核心交给 MobileTunnel，串行执行 step 并监听 NWPathMonitor 和低电量通知。系统睡眠和唤醒由 provider 转发，界面可见性由宿主消息传入。停止时等待 owner 清理完成后再释放实例。入口队列最多容纳 64 个 IPv4 包，单包上限 1280 字节。过期回调和超限包会被丢弃。

## 回归与设备验收

在有完整桌面依赖的主机执行 CTest，mobile 用例覆盖资源上限、空闲等待、唤醒风暴、过期路径事件、暂停和终止。ip-sdk 只链接公开符号。以下命令使用独立的本机临时网关、临时身份与回环网络，先确保测试网关端口空闲。

~~~sh
xcrun swiftc ios/Extension/RoutePlan.swift scripts/test-route-plan.swift -o build/test-route-plan
build/test-route-plan
python3 scripts/test-mobile-live.py build/mobile/libfastp2p.dylib /path/to/test-gateway --idle 50 --vpn --route-validator build/test-route-plan
xcrun swiftc ios/PacketInbox.swift scripts/test-packet-inbox.swift -o build/test-packet-inbox
build/test-packet-inbox
~~~

Android 离线 instrumentation 使用独立调试安装。测试范围包括两个隔离的 Keystore 包装记录、JNI、离线启动、代次及唤醒，无需网关。测试会在调试沙箱中保留两个测试身份。禁止使用正式客户端的应用数据。

~~~sh
adb shell am instrument -w cc.cslee.fastpeer.test/top.fastp2p.cclient.MobileInstrumentation
~~~

真机验收分别在非 Root Android 和已授权 Packet Tunnel 的 iPhone 上执行，记录系统、机型、网络类型及客户端版本。

| 场景 | 记录和判据 |
| --- | --- |
| 前台、锁屏、后台、省电、唤醒 | 相同条件下分别关闭及开启 VPN，比较每小时电量、唤醒、热状态、内存峰值。锁屏期间保持业务探测，检查无需重建的登录是否被重复重建 |
| Wi-Fi、蜂窝、飞行模式和回切 | 同步记录网络变更、登录、首次双向 IP 交付和首次业务成功的时间，分别统计中位数、P95、丢包与重试次数 |
| 直连、中继与恢复 | 在可控测试网确认路径和双向字节增长，校验文件摘要与 UDP 回显，确认恢复后能继续传输 |
| 用户停止、系统撤销、异常退出 | 禁止旧回调继续交付，系统撤销后不重抢 VPN。重启后核对同一账户身份，切换账户时不复用凭据 |
| 容量 | 同步增加活跃对端，记录 Android PSS 或扩展 footprint 和队列丢包，检查反复切换后 fd、内存和连接数是否回落 |

结构体布局、主机循环次数和本地回环重连只作为工程回归指标。耗电、持续可用性与实际蜂窝恢复时间以设备结果为准。
