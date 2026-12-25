/* FastP2P 引擎会话接口 v1，原型。只支持直连的 QUIC 线路。
 * 没有设置设备密钥时，对端身份只由网关担保，key_status 为 UNAVAILABLE。
 *
 * 与 fastp2p.h 并存，只新增符号，不改变 FASTP2P_ABI_VERSION 1 的任何现有函数。
 *
 * 线程：带 [任意线程] 的函数可以并发调用。带 [属主线程] 的函数只能在驱动 step/run 的线程、
 * 且不在回调内调用。所有字符串为 UTF-8，由引擎复制。输出结构的 struct_size 由调用方填写。 */
#ifndef FASTP2P_SESSION_H
#define FASTP2P_SESSION_H

#include "fastp2p.h"

#ifdef __cplusplus
extern "C" {
#endif

#define FASTP2P_SESSION_API 1u

/* 任何线路上都保证能提交的数据报长度。装不下时由引擎拆成两份。 */
#define FASTP2P_DATAGRAM_MAX 1280u
#define FASTP2P_HELLO_MAX 512u
#define FASTP2P_REASON_MAX 128u
#define FASTP2P_SERVICE_MAX 32u /* 含结尾 0。[a-z0-9.-]，例如 "fastremote.desktop" */
#define FASTP2P_INFINITE (-1)

typedef struct fastp2p_listener fastp2p_listener;
typedef struct fastp2p_session fastp2p_session;

/* 接在 fastp2p_result 的 0 至 -5 之后。 */
enum {
    FASTP2P_EAGAIN = -6,       /* 现在不能完成：队列满，或没有数据 */
    FASTP2P_ETIMEDOUT = -7,    /* 等待超时，对象仍然可用 */
    FASTP2P_EMSGSIZE = -8,     /* 数据报或缓冲区长度不符合要求 */
    FASTP2P_ECLOSED = -9,      /* 会话、通道、监听或引擎已经关闭 */
    FASTP2P_EDENIED = -10,     /* 网关或对端策略不允许 */
    FASTP2P_EUNSUPPORTED = -11,/* 对端或当前线路不支持 */
    FASTP2P_EKEY = -12,        /* 对端公钥与期望值不同，或不能证明持有私钥 */
    FASTP2P_EUNREACH = -13     /* 对端离线，或直连与中继都失败 */
};

/* ---- 引擎 ------------------------------------------------------------ */

/* 嵌入模式。启动前调用一次，[属主线程]。
 * 默认值面向第三方应用：不建网卡、不改路由和防火墙、不接受对端的端口转发请求。 */
enum {
    FASTP2P_EMBED_ALLOW_FORWARD = 1u, /* 允许对端经本机访问其他地址。默认拒绝 */
    FASTP2P_EMBED_SERVE_RELAY = 2u,   /* 允许本机为其他设备中继。默认拒绝 */
    FASTP2P_EMBED_PORT_MAPPING = 4u   /* 允许请求路由器端口映射 */
};
FASTP2P_API int fastp2p_client_set_embedded(fastp2p_client *, unsigned flags);

/* 设备密钥，32 字节 Ed25519 种子。存储由宿主负责，引擎不写文件。启动前设置，[属主线程]。
 * 沿用移动分支已有的名称和语义。设置后，每个会话都会与同样设置了密钥的对端互验。 */
FASTP2P_API int fastp2p_client_set_enrollment_seed(fastp2p_client *, const uint8_t *seed, size_t size);
FASTP2P_API int fastp2p_identity_generate(uint8_t seed[32]);
FASTP2P_API int fastp2p_identity_public(const uint8_t seed[32], uint8_t public_key[32]);

/* 网关管理页显示的应用名和设备名，最长 31 和 128 字节。只供显示，不参与登录和授权。
 * 启动前设置，[属主线程]。 */
FASTP2P_API int fastp2p_client_set_display(fastp2p_client *, const char *app, const char *device);

/* 在当前线程循环调用 step，直到停止。与宿主自行调用 step 二选一。 */
FASTP2P_API int fastp2p_client_run(fastp2p_client *);
/* [任意线程]，也可在回调内调用。使 run 尽快返回，不等待。 */
FASTP2P_API int fastp2p_client_request_stop(fastp2p_client *);
/* [任意线程]。唤醒正在等待的 step。发送函数会自动唤醒，宿主一般不需要。 */
FASTP2P_API int fastp2p_client_wake(fastp2p_client *);

/* ---- 对端和线路 ------------------------------------------------------ */

typedef enum {
    FASTP2P_KEY_UNAVAILABLE = 0, /* 旧版对端或不支持验证的线路，只有网关担保 */
    FASTP2P_KEY_PROVEN = 1,      /* 对端已证明持有 peer_key 的私钥，但宿主尚未固定它 */
    FASTP2P_KEY_PINNED = 2       /* 仅发起方：对端已证明持有 expected_key */
} fastp2p_key_status;

typedef enum {
    FASTP2P_PATH_NONE = 0,
    FASTP2P_PATH_LAN = 1,
    FASTP2P_PATH_DIRECT = 2,
    FASTP2P_PATH_NODE_RELAY = 3,
    FASTP2P_PATH_SITE_RELAY = 4
} fastp2p_path_kind;

typedef enum {
    FASTP2P_SESSION_CONNECTING = 0,
    FASTP2P_SESSION_PENDING = 1, /* 链路和身份已就绪，等待被控方 accept */
    FASTP2P_SESSION_OPEN = 2,
    FASTP2P_SESSION_CLOSED = 3
} fastp2p_session_state;

typedef struct {
    size_t struct_size;
    fastp2p_session_state state;
    int incoming;
    char peer_node[32];      /* 显示和查找用，不能作为授权依据 */
    uint8_t peer_key[32];    /* key_status 不为 UNAVAILABLE 时有效 */
    fastp2p_key_status key_status;
    char pairing_code[8];    /* 6 位数字，进入 PENDING 后两端相同。空串 = 没有验证设备密钥 */
    char service[FASTP2P_SERVICE_MAX];
    int close_code;          /* 引擎错误为负，应用自定义为 0 或正数 */
    char close_reason[FASTP2P_REASON_MAX];
} fastp2p_session_info;

typedef struct {
    size_t struct_size;
    uint64_t path_epoch;          /* 每次换路加一 */
    fastp2p_path_kind path;
    fastp2p_transport transport;
    int datagrams_native;         /* 0 = 数据报借可靠流传送，丢包时会一起等待 */
    uint32_t datagram_efficient;  /* 不拆包能装下的长度：1280 或 1152 */
    uint32_t rtt_us, rtt_min_us, rtt_var_us; /* 0 = 尚无样本 */
    uint64_t delivery_rate_bps;   /* 最近 1 秒对端确认收到的速率，含包头 */
    uint32_t send_waiting_percent; /* 最近 1 秒里，有数据却发不出去的时间占比。
                                      接近 0 时，上面的速率只反映应用发了多少；
                                      很高时，它就是当前路径的上限 */
    uint64_t packets_sent, packets_lost;     /* 当前 path_epoch 内，外层包 */
    uint64_t bytes_sent, bytes_received;
} fastp2p_session_stats;

/* ---- 建立会话 -------------------------------------------------------- */

enum {
    FASTP2P_CONNECT_NO_RELAY = 1u,    /* 只用局域网或直连 */
    FASTP2P_CONNECT_REQUIRE_KEY = 2u  /* 对端没有设备密钥时以 EUNSUPPORTED 失败，不退回网关担保。
                                         本机没有设置密钥时 connect 返回 ESTATE。expected_key 隐含此项 */
};
typedef struct {
    size_t struct_size;
    const char *peer_node;
    const char *service;
    const uint8_t *expected_key; /* 32 字节，或 NULL 表示首次连接 */
    unsigned flags;
    unsigned timeout_ms;         /* 0 = 20000。只限建立链路，等待对方 accept 另有 60 秒 */
    const void *hello;           /* 双方都有密钥时，互验通过后才发出。对方 accept 前可读。
                                    首次连接尚未核对短码，不要放密码 */
    size_t hello_size;
} fastp2p_connect_options;

/* [任意线程]。立即返回 CONNECTING 状态的会话，结果用 wait 或 info 取得。 */
FASTP2P_API int fastp2p_session_connect(fastp2p_client *, const fastp2p_connect_options *,
                                        fastp2p_session **out);

/* 控制端没有证明设备密钥时以 EDENIED 拒绝。本机没有设置密钥时 listen 返回 ESTATE。 */
enum { FASTP2P_LISTEN_REQUIRE_KEY = 1u };
typedef struct {
    size_t struct_size;
    const char *service;
    unsigned backlog;  /* 0 = 8。超出时直接拒绝新请求 */
    unsigned flags;
} fastp2p_listen_options;

/* [任意线程]。同一服务名同时只能有一个监听。 */
FASTP2P_API int fastp2p_listen(fastp2p_client *, const fastp2p_listen_options *, fastp2p_listener **out);
/* 取出一个 PENDING 会话。必须接着调用 accept 或 close。60 秒未决定时引擎自动拒绝。 */
FASTP2P_API int fastp2p_listener_next(fastp2p_listener *, int timeout_ms, fastp2p_session **out);
FASTP2P_API void fastp2p_listener_release(fastp2p_listener *);

/* 读取对方的 hello。*size 传入容量，返回实际长度。 */
FASTP2P_API int fastp2p_session_hello(fastp2p_session *, void *buffer, size_t *size);
/* 在此之前先 open 好本端通道，可避免丢掉最早到达的数据报。 */
FASTP2P_API int fastp2p_session_accept(fastp2p_session *);

/* ---- 事件 ------------------------------------------------------------ */

enum {
    FASTP2P_ON_OPEN = 1u,
    FASTP2P_ON_CLOSED = 2u,
    FASTP2P_ON_PATH = 4u,     /* 线路或 datagram_efficient 变化，应重新读取 stats */
    FASTP2P_ON_READABLE = 8u, /* 至少一个通道有数据 */
    FASTP2P_ON_WRITABLE = 16u,/* 曾返回 EAGAIN 的通道降到低水位 */
    FASTP2P_ON_PENDING = 32u  /* 身份已就绪，可读取 peer_key 和 pairing_code */
};
/* [任意线程]。等待 mask 中的任一事件，返回发生的事件位（正数）或错误码。
 * PENDING、OPEN 和 CLOSED 一经发生就持续报告，其余在返回后清除。CLOSED 总会被报告。 */
FASTP2P_API int fastp2p_session_wait(fastp2p_session *, unsigned mask, int timeout_ms);

/* 可选，供异步框架使用。在引擎线程执行，只能置标志或唤醒其他线程，不能阻塞，
 * 不能调用除 request_stop、wake 之外的引擎函数。传 NULL 会等待进行中的回调结束后返回，
 * 因此不能在回调内解除。 */
typedef void (*fastp2p_notify_fn)(fastp2p_session *, unsigned events, void *user);
FASTP2P_API int fastp2p_session_set_notify(fastp2p_session *, fastp2p_notify_fn, void *user);

FASTP2P_API int fastp2p_session_get_info(fastp2p_session *, fastp2p_session_info *);
FASTP2P_API int fastp2p_session_get_stats(fastp2p_session *, fastp2p_session_stats *);

/* 停止收发并通知对方。已写入可靠通道的数据最多再送 linger_ms，0 = 立即丢弃。 */
FASTP2P_API int fastp2p_session_close(fastp2p_session *, int code, const char *reason,
                                      unsigned linger_ms);
/* 会话按引用计数管理。返回句柄时计数为 1，每多一个线程持有就 retain 一次。
 * 最后一次 release 会以代码 0 关闭仍打开的会话。 */
FASTP2P_API void fastp2p_session_retain(fastp2p_session *);
FASTP2P_API void fastp2p_session_release(fastp2p_session *);

/* ---- 通道 ------------------------------------------------------------ */

typedef enum { FASTP2P_CHANNEL_STREAM = 1, FASTP2P_CHANNEL_DATAGRAM = 2 } fastp2p_channel_kind;
typedef enum {
    FASTP2P_PRIORITY_REALTIME = 0, /* 输入、控制 */
    FASTP2P_PRIORITY_MEDIA = 1,    /* 声音、画面 */
    FASTP2P_PRIORITY_BULK = 2      /* 文件 */
} fastp2p_priority;

typedef struct {
    size_t struct_size;
    uint8_t id;                 /* 1 至 255，由应用协议约定，两端相同 */
    fastp2p_channel_kind kind;
    fastp2p_priority priority;
    uint32_t send_queue_bytes;  /* 0 = 默认：流 1 MiB，数据报 512 KiB */
    uint32_t recv_queue_bytes;  /* 数据报用，0 = 2 MiB。原型中流固定为 1 MiB */
    uint32_t max_age_ms;        /* 数据报排队超过此时间即丢弃。0 = 不按时间丢弃 */
} fastp2p_channel_options;

/* [任意线程]。两端都要 open 同一编号和类型，不需要先后约定。类型不同时通道以 EINVAL 关闭。
 * 本端 open 之前到达的数据报被丢弃，流数据则留在对端等待。 */
FASTP2P_API int fastp2p_channel_open(fastp2p_session *, const fastp2p_channel_options *);
/* 流：不再发送，对端读完后得到 ECLOSED。数据报：立即停用本端通道。 */
FASTP2P_API int fastp2p_channel_finish(fastp2p_session *, uint8_t channel);

typedef struct {
    const void *head;  /* 应用包头，可为 NULL */
    size_t head_size;
    const void *body;
    size_t body_size;
} fastp2p_slice;

/* 数据报。按顺序提交 count 个，*queued 返回已进入队列的个数。
 * 全部入队返回 OK，队列满返回 EAGAIN，单个超过 1280 返回 EMSGSIZE。
 * 函数返回后缓冲区即可复用。同一通道内引擎不改变顺序，也不因长度调整优先级。
 * 入队不表示送达。 */
FASTP2P_API int fastp2p_datagram_send(fastp2p_session *, uint8_t channel, const fastp2p_slice *,
                                      size_t count, size_t *queued);
/* 丢弃本端尚未发出的数据报，返回丢弃个数或错误码。用于放弃旧画面。 */
FASTP2P_API int fastp2p_datagram_discard(fastp2p_session *, uint8_t channel);

typedef struct {
    void *data;
    size_t capacity;       /* 至少 FASTP2P_DATAGRAM_MAX */
    size_t size;           /* 输出 */
    uint64_t received_us;  /* 输出，本机单调时钟，引擎从 socket 读出的时间 */
} fastp2p_datagram;

/* 返回收到的个数（至少 1）或错误码。等到第一个后不再等待，只取走已到达的。
 * 接收队列满时丢最旧的，并计入 dropped。 */
FASTP2P_API int fastp2p_datagram_recv(fastp2p_session *, uint8_t channel, fastp2p_datagram *,
                                      size_t count, int timeout_ms);

/* 可靠流，字节序列，不保留写入边界。允许部分写入，*done 总是有效。 */
FASTP2P_API int fastp2p_stream_write(fastp2p_session *, uint8_t channel, const void *data,
                                     size_t size, size_t *done, int timeout_ms);
FASTP2P_API int fastp2p_stream_read(fastp2p_session *, uint8_t channel, void *data, size_t capacity,
                                    size_t *done, int timeout_ms);

typedef struct {
    size_t struct_size;
    uint32_t send_queued_bytes, recv_queued_bytes;
    uint64_t sent, received;                     /* 数据报为个数，流为字节 */
    uint64_t expired, discarded, recv_dropped;   /* 仅数据报 */
    uint64_t split;                              /* 因线路较窄而拆开的数据报 */
} fastp2p_channel_stats;
FASTP2P_API int fastp2p_channel_get_stats(fastp2p_session *, uint8_t channel, fastp2p_channel_stats *);

/* 静态字符串，便于日志。 */
FASTP2P_API const char *fastp2p_strerror(int code);

#ifdef __cplusplus
}
#endif
#endif
