# fp_peer 逻辑对端

独立 C11 模块，只依赖相邻的 fp_path。每个授权对端一个实例，由宿主的同一事件循环串行调用。无堆分配、锁、系统时钟、密钥或 socket。CLI 和 SDK 已编译该模块，[站点 Mesh 适配层](../relay/README.md)已将逻辑对端接到 SDWAN 主机路由。原生节点中继和直连仍沿用客户端现有的隧道槽。

1. 授权时用全新非零 scope 和单调时钟下的到期时间调用 fp_peer_init。每次重授权更换 scope。对端和虚拟 IP 映射由宿主管理。
2. 物理连接或中继配对创建时分配独立的非零 binding，不能直接使用可复用的槽位号。站点按连接和对端管理引用。每次验证递增该种路径的 generation，调用 fp_peer_begin。超时和授权到期均使用纳秒绝对时间。
3. 只允许候选收发验证消息。宿主认证挑战、随机数和方向，从实际接收绑定解析入口，并用 fp_peer_confirm 核对预期和实际入口。不得根据远端自报选择入口。新尝试覆盖同类待验证项，保留已验证项直至同类新验证成功、失效或过期。
4. 每批事件结束后调用 fp_peer_select，一次选出有效的 D、R、S 中优先级最高的发送路径。返回 binding 为零表示当前不可达。每个业务包只走一条路。接收时调用 fp_peer_accepts，已验证备用路径可交付迟到包。还须验证密文和内层源地址。
5. 失败时用准确的 link 调用 fp_peer_drop。物理连接断开时撤销它承载的所有待验证和已验证引用。宿主遍历持有的引用，用 fp_peer_holds 检查是否仍需保留。多个对端共用的站点连接由宿主统一计数，最后一个引用释放前不可关闭。撤权时立即 fp_peer_revoke，清队列并销毁对应密钥。

每个路径保留独立的加密和传输状态。回到热备路径沿用原来的计数器，重建连接生成新会话材料。逻辑切换不代表代理字节流可迁移。

## 单独测试

在 fastpeer 根目录执行。

    cmake -S core/peer -B build/peer -DCMAKE_BUILD_TYPE=Release
    cmake --build build/peer
    ctest --test-dir build/peer --output-on-failure

完整测试构建还会生成 test-native-site（Unix 桌面 CLI 构建）。不带参数运行时使用内存帧。跨仓库测试由 gateway 的 cmd/fastpeer-relay/README.md 描述。
