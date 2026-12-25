/* Local-only, bounded, nonblocking control channel. No log payloads or credentials
 * leave the service. All profile mutations run on the same thread as the core. */
#include "platform.h"
#include "ui_control.h"
#include "app_access.h"
#include "github_update.h"
#include "install.h"
#include "update.h"
#include "config_internal.h"
#include "config_sync.h"
#include <openssl/sha.h>
#include "bootstrap.h"
#include "fp_enroll.h"
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <sys/stat.h>
#ifdef _WIN32
#include <afunix.h>
#include <aclapi.h>
#include <sddl.h>
#include <io.h>
#define unlink _unlink
#else
#include <sys/un.h>
#include <sys/file.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <unistd.h>
#endif

#define SLOTS 12
#define LINE 2048
#define SEC UINT64_C(1000000000)
typedef struct {
    op_socket fd;
    char input[LINE];
    size_t used;
    char *output;
    size_t offset, length;
    int watch, read_only;
    uint64_t sent, deadline;
} session;
static session slots[SLOTS];
static op_socket server = OP_INVALID_SOCKET;
static char endpoint[108], profile_path[4096], intent_path[4108], host[256];
static int port, configured, wanted, failed, machine;
static int no_tun, socks_port = 1080, access_failed, switching;
int fp_ui_socks_port(void) {
    return no_tun ? socks_port : 0;
}
void fp_ui_access_failed(void) {
    access_failed = 1;
}
/* Never share a serialized reply across access levels. */
static char *snapshot[2];
static uint64_t generation, next_sample, next_poll;
static int previously_running, rejected;
void fp_ui_login_result(int denied) {
    rejected = denied;
    next_sample = 0;
}
#ifdef _WIN32
static HANDLE lock = INVALID_HANDLE_VALUE;
static op_socket status_server = OP_INVALID_SOCKET;
static char status_endpoint[108];
/* Like Tailscale, the first desktop user to open FastPeer owns the service:
 * that account may operate it without elevation. Others only view. */
static char owner_path[4110];
static PSID owner_sid;
static int interactive_process(DWORD pid);
static int (*interactive)(DWORD pid) = interactive_process;
static const char *claim(session *s);
#else
static int lock = -1;
static gid_t operator_group;
#endif
static json_object *get(json_object *o, const char *k) {
    json_object *v = NULL;
    if (o)
        json_object_object_get_ex(o, k, &v);
    return v;
}
static const char *str(json_object *o, const char *k) {
    json_object *v = get(o, k);
    if (!json_object_is_type(v, json_type_string))
        return "";
    const char *s = json_object_get_string(v);
    return strlen(s) == (size_t)json_object_get_string_len(v) ? s : "";
}
static int exists(const char *path) {
    struct stat st;
    return !stat(path, &st) || errno != ENOENT;
}
static int persist(const char *path, json_object *o) {
    const char *text = json_object_to_json_string_ext(o, JSON_C_TO_STRING_PLAIN);
    return machine ? fastp2p_profile_write_machine(path, text) : fastp2p_profile_write(path, text);
}
static void remember_apps(json_object *apps);
static json_object *account; /* who signed this device in, if anyone */
/* The built-in gateway takes accounts now. A token saved for it by an earlier
 * version is dropped once, and the device waits to be signed in. */
#define TOKEN_CHOSEN "tokenLogin" /* in the profile: joined with a token since then */
static int outdated;
static uint64_t next_retire;
static void metadata(json_object *root) {
    json_object *who = get(root, "account");
    json_object_put(account);
    account = json_object_is_type(who, json_type_object) ? json_object_get(who) : NULL;
    remember_apps(get(root, "apps"));
    json_object *n = get(root, "network"), *t = get(n, "Token");
    snprintf(host, sizeof(host), "%s", str(n, "ServerHost"));
    port = json_object_get_int(get(n, "ServerPort"));
    if (!port)
        port = 27183;
    configured = host[0] && t && json_object_get_uint64(t) != 0;
    outdated = configured && !account && !json_object_get_boolean(get(root, TOKEN_CHOSEN)) &&
               fastp2p_builtin_ca(host, (unsigned)port) != NULL;
}
/* Local preferences live beside connection intent, outside gateway sync. */
static json_object *mesh_apps;
static fp_access *managed_access;

static int write_intent(int enabled, int app, int proxy_port, json_object *rules) {
    json_object *o = json_object_new_object();
    json_object_object_add(o, "connect", json_object_new_boolean(enabled));
    json_object_object_add(o, "mode", json_object_new_string(app ? "no-tun" : "tun"));
    json_object_object_add(o, "socksPort", json_object_new_int(proxy_port));
    if (rules && json_object_array_length(rules))
        json_object_object_add(o, "meshForwards", json_object_get(rules));
    int rc = persist(intent_path, o);
    json_object_put(o);
    return rc;
}

static int save_intent(int enabled, int app, int proxy_port) {
    int rc = write_intent(enabled, app, proxy_port, mesh_apps);
    if (!rc) {
        no_tun = app;
        socks_port = proxy_port;
        access_failed = 0;
        wanted = enabled;
        failed = 0;
        rejected = 0;
        next_sample = 0;
    }
    return rc;
}
static int intent(int enabled) {
    return save_intent(enabled, no_tun, socks_port);
}

static int valid_port(json_object *p) {
    return json_object_is_type(p, json_type_int) && json_object_get_int64(p) >= 1024 &&
           json_object_get_int64(p) <= 65535;
}

static int forward_uses_port(int local);
static const char *set_mode(json_object *q, int running) {
    const char *mode = str(q, "mode");
    int app = !strcmp(mode, "no-tun");
    if (!app && strcmp(mode, "tun"))
        return "请选择 TUN 或无 TUN 模式";
    int next = socks_port;
    json_object *p = NULL;
    if (json_object_object_get_ex(q, "socksPort", &p)) {
        if (!app || !valid_port(p))
            return "无 TUN 的 SOCKS5 端口应为 1024–65535";
        next = json_object_get_int(p);
    }
    if (app == no_tun && next == socks_port && !access_failed)
        return NULL;
    json_object *confirm = get(q, "reconnect");
    if (wanted && (!json_object_is_type(confirm, json_type_boolean) || !json_object_get_boolean(confirm)))
        return "切换模式会中断当前连接，请确认重连";
    if (app) {
        if (forward_uses_port(next))
            return "SOCKS5 端口已被启用的端口转发规则使用";
        /* Check before tearing down the active tunnel. Startup binds again and
         * fails closed if a different process has taken the port meanwhile. */
        op_socket fd = fp_access_listener(0, (uint16_t)next);
        if (fd < 0)
            return "SOCKS5 端口不可用，请更换端口";
        op_close(fd);
    }
    if (save_intent(wanted, app, next))
        return "无法保存接入模式";
    switching = running && wanted;
    return NULL;
}
static int valid_host(const char *s) {
    size_t len = strlen(s);
    if (!len || len > 253)
        return 0;
    unsigned char addr[16];
    if (inet_pton(AF_INET6, s, addr) == 1)
        return 1;
    unsigned label = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (ch == '.') {
            if (!label || s[i - 1] == '-')
                return 0;
            label = 0;
            continue;
        }
        if (ch >= 128 || !(isalnum(ch) || (ch == '-' && label)) || ++label > 63)
            return 0;
    }
    return label && s[len - 1] != '-';
}
/* Only the operator snapshot contains local forward targets. Keep a reference
 * to the last apps array while the managed network instance is stopped. */
static json_object *saved_apps;
static void remember_apps(json_object *apps) {
    if (saved_apps == apps)
        return;
    json_object_put(saved_apps);
    saved_apps = json_object_get(apps);
}

static size_t app_count(json_object *apps) {
    return json_object_is_type(apps, json_type_array) ? json_object_array_length(apps) : 0;
}

static int app_enabled(json_object *a) {
    return !get(a, "Enabled") || json_object_get_boolean(get(a, "Enabled"));
}

static int apps_use_port(json_object *apps, int local) {
    for (size_t i = 0; i < app_count(apps); ++i) {
        json_object *a = json_object_array_get_idx(apps, i);
        if (app_enabled(a) && json_object_get_int(get(a, "SrcPort")) == local)
            return 1;
    }
    return 0;
}

static int forward_uses_port(int local) {
    return apps_use_port(saved_apps, local) || apps_use_port(mesh_apps, local);
}

static const char *app_bind(json_object *a) {
    const char *addr = str(a, "BindIP");
    return *addr ? addr : "127.0.0.1";
}

/* Only local loopback -> mesh /32. Never pass these records to config_sync
 * or create a legacy app tunnel. The IP adapter resolves peers on demand. */
static int mesh_rule(json_object *a, fp_access_rule *rule) {
    const char *peer = str(a, "PeerNode"), *proto = str(a, "Protocol");
    json_object *dst = get(a, "DstPort");
    if (!valid_port(get(a, "SrcPort")) || !json_object_is_type(dst, json_type_int) ||
        json_object_get_int64(dst) < 1 || json_object_get_int64(dst) > 65535 ||
        (strcmp(proto, "tcp") && strcmp(proto, "udp")) || strcmp(app_bind(a), "127.0.0.1") ||
        strcmp(str(a, "UnderlayProtocol"), "mesh") || *str(a, "DstHost") ||
        !*peer || strlen(peer) >= sizeof(rule->host) || strchr(peer, ':'))
        return -1;
    *rule = (fp_access_rule){.kind = !strcmp(proto, "udp") ? FP_ACCESS_UDP : FP_ACCESS_TCP,
                             .port = (uint16_t)json_object_get_int(get(a, "SrcPort")),
                             .target = (uint16_t)json_object_get_int(dst)};
    strcpy(rule->host, peer);
    return 0;
}

void fp_ui_set_access(fp_access *access) {
    managed_access = access;
    if (!access)
        return;
    for (size_t i = 0; i < app_count(mesh_apps); ++i) {
        json_object *a = json_object_array_get_idx(mesh_apps, i);
        fp_access_rule r;
        /* Isolate a single occupied port. The snapshot reports it individually. */
        if (app_enabled(a) && !mesh_rule(a, &r))
            fp_access_change_forward(access, NULL, &r, NULL, NULL);
    }
}

static int persist_mesh(void *rules) {
    return write_intent(wanted, no_tun, socks_port, rules);
}

static const char *apply_mesh(json_object *apps, json_object *before, json_object *after) {
    fp_access_rule from, to;
    unsigned active = 0;
    for (size_t i = 0; i < app_count(apps); ++i)
        if (app_enabled(json_object_array_get_idx(apps, i)))
            ++active;
    if (active >= FP_ACCESS_LISTENERS)
        return "Mesh 规则已达监听上限，请先停用其他规则";
    if (after && mesh_rule(after, &to))
        return "Mesh 规则无效，请检查节点名、组网 IPv4 和端口";
    if (managed_access) {
        int remove = before && app_enabled(before) && !mesh_rule(before, &from);
        int rc = fp_access_change_forward(managed_access, remove ? &from : NULL,
                                          after && app_enabled(after) ? &to : NULL, persist_mesh, apps);
        if (rc)
            return rc == -2 ? "无法保存 Mesh 规则" : "无法监听本机端口，请检查端口占用或权限";
    } else if (persist_mesh(apps)) {
        return "无法保存 Mesh 规则";
    }
    json_object_put(mesh_apps);
    mesh_apps = json_object_get(apps);
    return NULL;
}

/* Use a digest of the rules only. A topology refresh must not invalidate an
 * editor, but a concurrent delete must never retarget an array index. */
static void apps_revision(json_object *apps, char out[65]) {
    json_object *both = json_object_new_array();
    json_object_array_add(both, apps ? json_object_get(apps) : json_object_new_array());
    json_object_array_add(both, json_object_get(mesh_apps));
    const char *text = json_object_to_json_string_ext(both, JSON_C_TO_STRING_PLAIN);
    unsigned char hash[32];
    out[0] = 0;
    int ok = text && SHA256((const unsigned char *)text, strlen(text), hash);
    json_object_put(both);
    if (!ok)
        return;
    for (int i = 0; i < 32; ++i)
        snprintf(out + 2 * i, 3, "%02x", hash[i]);
}

static void forward_status(fastp2p_client *c, json_object *status) {
    if (c)
        remember_apps(fp_config_sync_apps());
    char revision[65];
    apps_revision(saved_apps, revision);
    json_object_object_add(status, "forwardRevision", json_object_new_string(revision));
    json_object *list = json_object_new_array();
    json_object_object_add(status, "forwards", list);
    json_object_object_add(status, "meshForward", json_object_new_boolean(1));
    size_t legacy = app_count(saved_apps);
    for (size_t i = 0; i < legacy + app_count(mesh_apps); ++i) {
        json_object *a = i < legacy ? json_object_array_get_idx(saved_apps, i)
                                   : json_object_array_get_idx(mesh_apps, i - legacy);
        json_object *v = json_object_new_object();
        int local = json_object_get_int(get(a, "SrcPort")), enabled = app_enabled(a);
        const char *proto = str(a, "Protocol"), *via = str(a, "UnderlayProtocol");
        if (!*via)
            via = (json_object_get_int(get(a, "PunchPriority")) & 2) ? "tcp" : "quic";
        const char *state = "disabled";
        if (enabled && i >= legacy) {
            fp_access_rule r;
            state = !no_tun ? "paused" : !c ? "stopped" :
                    !mesh_rule(a, &r) && fp_access_listening(managed_access, &r) ? "listening" : "unavailable";
        } else if (enabled) {
            state = fp_ui_forward_state(c, !strcmp(proto, "udp"), local);
        }
        json_object_object_add(v, "name", json_object_new_string(str(a, "AppName")));
        json_object_object_add(v, "bind", json_object_new_string(app_bind(a)));
        json_object_object_add(v, "listen", json_object_new_int(local));
        json_object_object_add(v, "protocol", json_object_new_string(proto));
        json_object_object_add(v, "peer", json_object_new_string(str(a, "PeerNode")));
        json_object_object_add(v, "host", json_object_new_string(str(a, "DstHost")));
        json_object_object_add(v, "port", json_object_new_int(json_object_get_int(get(a, "DstPort"))));
        json_object_object_add(v, "via", json_object_new_string(via));
        json_object_object_add(v, "state", json_object_new_string(state));
        json_object_array_add(list, v);
    }
}

static const char *edit_forward(json_object *apps, json_object *q, fastp2p_client *c,
                                size_t at, int mesh, json_object *others) {
    const char *action = str(q, "action");
    int add = !strcmp(action, "add"), edit = !strcmp(action, "edit");
    size_t count = app_count(apps);
    if (add && count + app_count(others) >= 64)
        return "最多保存 64 条端口转发规则";
    if (!strcmp(action, "delete"))
        return json_object_array_del_idx(apps, at, 1) ? "删除规则失败" : NULL;
    if (!add && !edit && strcmp(action, "enable") && strcmp(action, "disable"))
        return "不支持的转发操作";
    if (add)
        json_object_array_add(apps, json_object_new_object());
    json_object *a = json_object_array_get_idx(apps, at);
    if (!json_object_is_type(a, json_type_object))
        return "规则格式无效";
    if (!strcmp(action, "disable")) {
        json_object_object_add(a, "Enabled", json_object_new_boolean(0));
        return NULL;
    }
    if (add || edit) {
        json_object *r = get(q, "rule");
        const char *name = str(r, "name"), *peer = str(r, "peer"), *dst = str(r, "host");
        const char *proto = str(r, "protocol"), *via = str(r, "via"), *bind = str(r, "bind");
        json_object *local = get(r, "listen"), *remote = get(r, "port");
        if (!*name || strlen(name) > 63 || *name == '#' || isspace((unsigned char)*name))
            return "请填写规则名，最长 63 字节，不能以 # 或空白开头";
        for (const unsigned char *p = (const unsigned char *)name; *p; ++p)
            if (*p < 32 || *p == 127)
                return "规则名不能包含控制字符";
        if (!valid_port(local) || !json_object_is_type(remote, json_type_int) ||
            json_object_get_int64(remote) < 1 || json_object_get_int64(remote) > 65535)
            return "本机端口应为 1024–65535，目标端口应为 1–65535";
        if ((strcmp(via, "mesh") == 0) != mesh)
            return "请新建规则以变更 Mesh 或传统转发类型";
        struct in_addr literal;
        int numeric = mesh && inet_pton(AF_INET, peer, &literal) == 1;
        if ((!numeric && (strlen(peer) < (mesh ? 1u : 8u) || strlen(peer) > 31 ||
             strspn(peer, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-") != strlen(peer))) ||
            (c && !strcmp(peer, fastp2p_client_node(c))))
            return mesh ? "请填写其他设备的节点名或组网 IPv4" : "请填写其他设备的节点名（8–31 位字母、数字、横线或下划线）";
        if (mesh && (*dst || (*bind && strcmp(bind, "127.0.0.1"))))
            return "Mesh 仅监听 127.0.0.1，目标为组网节点，无需指定目标主机";
        if (!mesh && !valid_host(dst))
            return "目标主机地址无效";
        if ((strcmp(proto, "tcp") && strcmp(proto, "udp")) ||
            (!mesh && strcmp(via, "tcp") && strcmp(via, "quic") && (add || strcmp(via, str(a, "UnderlayProtocol")))))
            return "业务协议应为 TCP 或 UDP，传统隧道协议应为 TCP 或 QUIC";
        for (size_t i = 0; i < app_count(others); ++i)
            if (!strcmp(name, str(json_object_array_get_idx(others, i), "AppName")))
                return "规则名已存在";
        for (size_t i = 0; i < count; ++i)
            if (i != at && !strcmp(name, str(json_object_array_get_idx(apps, i), "AppName")))
                return "规则名已存在";
        json_object_object_add(a, "AppName", json_object_new_string(name));
        json_object_object_add(a, "Protocol", json_object_new_string(proto));
        json_object_object_add(a, "UnderlayProtocol", json_object_new_string(via));
        json_object_object_add(a, "BindIP", json_object_new_string(*bind ? bind : "127.0.0.1"));
        json_object_object_add(a, "SrcPort", json_object_get(local));
        json_object_object_add(a, "PeerNode", json_object_new_string(peer));
        json_object_object_add(a, "DstHost", json_object_new_string(dst));
        json_object_object_add(a, "DstPort", json_object_get(remote));
    } else {
        json_object_object_add(a, "Enabled", json_object_new_boolean(1));
    }
    if (strcmp(app_bind(a), "127.0.0.1") && strcmp(app_bind(a), "::1"))
        return "本机控制接口只允许监听 127.0.0.1 或 ::1";
    int local = json_object_get_int(get(a, "SrcPort"));
    if (local < 1024 || local > 65535)
        return "本机端口应为 1024–65535";
    if (app_enabled(a)) {
        if ((no_tun || mesh) && local == socks_port)
            return "本机端口已用于无 TUN 模式的 SOCKS5";
        for (size_t i = 0; i < count + app_count(others); ++i) {
            json_object *other = i < count ? json_object_array_get_idx(apps, i)
                                           : json_object_array_get_idx(others, i - count);
            if ((add || i != at) && app_enabled(other) && local == json_object_get_int(get(other, "SrcPort")) &&
                !strcmp(str(a, "Protocol"), str(other, "Protocol")))
                return "相同协议的本机端口已被其他转发规则使用";
        }
        if (!c && !fp_ui_forward_available(app_bind(a), !strcmp(str(a, "Protocol"), "udp"), (uint16_t)local))
            return "无法监听本机端口，请检查端口占用或权限";
    }
    return NULL;
}

static const char *change_forward(fastp2p_client *c, json_object *q) {
    if (!configured)
        return "请先配置网关";
    if (switching || (!c && wanted))
        return "正在切换连接，请稍后重试";
    if (machine && fastp2p_runtime_prepare(profile_path))
        return "服务配置权限无效";
    json_object *root = fastp2p_profile_read(profile_path), *apps = NULL;
    json_object *old = get(root, "apps");
    const char *err = NULL;
    char revision[65];
    apps_revision(old, revision);
    if (!root || (old && !json_object_is_type(old, json_type_array))) {
        err = "无法读取已有转发规则";
    } else if (!*revision || strcmp(str(q, "revision"), revision)) {
        if (!c)
            remember_apps(old);
        err = "转发规则已变化，请刷新后重试";
    } else if (json_object_get_boolean(get(get(root, "_fastp2pManaged"), "pending"))) {
        err = "正在应用网关配置，请稍后重试";
    } else {
        const char *action = str(q, "action");
        int add = !strcmp(action, "add");
        json_object *index = get(q, "index");
        int64_t id = json_object_get_int64(index);
        size_t legacy = app_count(old);
        if (!add && (!json_object_is_type(index, json_type_int) || id < 1 ||
                     (uint64_t)id > legacy + app_count(mesh_apps))) {
            err = "找不到这条转发规则";
            goto done;
        }
        int mesh = add ? !strcmp(str(get(q, "rule"), "via"), "mesh") : (size_t)id > legacy;
        json_object *source = mesh ? mesh_apps : old;
        size_t at = add ? app_count(source) : (size_t)id - 1 - (mesh ? legacy : 0);
        if (source && json_object_deep_copy(source, &apps, NULL)) {
            err = "无法复制转发规则";
            goto done;
        }
        if (!source)
            apps = json_object_new_array();
        err = apps ? edit_forward(apps, q, c, at, mesh, mesh ? old : mesh_apps) : "无法创建规则";
        if (!err && mesh) {
            json_object *before = add ? NULL : json_object_array_get_idx(source, at);
            json_object *after = !strcmp(action, "delete") ? NULL : json_object_array_get_idx(apps, at);
            err = apply_mesh(apps, before, after);
        } else if (!err && c) {
            err = fp_config_sync_apply_apps(c, root, apps);
        } else if (!err) {
            json_object_object_add(root, "apps", json_object_get(apps));
            if (fp_config_validate_json(json_object_to_json_string_ext(root, JSON_C_TO_STRING_PLAIN)))
                err = "转发配置无效，请检查节点名、地址和端口冲突";
            else if (persist(profile_path, root))
                err = "无法保存配置";
        }
        if (!err && !mesh)
            remember_apps(apps);
    }
done:
    json_object_put(apps);
    json_object_put(root);
    next_sample = 0;
    return err;
}

/* The gateway's rule for node names, which an account login must keep. */
static int valid_node(const char *s) {
    size_t n = strlen(s);
    return n >= 8 && n <= 31 &&
           strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") == n;
}

static void add_text(json_object *to, const char *key, const char *value) {
    json_object_object_add(to, key, json_object_new_string(value));
}
/* What a gateway configured belongs to its network, not to the next one. */
static void forget_network(json_object *root) {
    json_object_object_del(root, "sdwan");
    json_object_object_del(root, "_fastp2pManaged");
}

/* Forget the token and the account; the device key and the user's own rules
 * stay. The login site has signed the device out, unless it never signed in. */
static const char *sign_out(void) {
    if (wanted)
        return "请先断开连接，再修改配置";
    if (machine && fastp2p_runtime_prepare(profile_path)) return "服务配置权限无效";
    json_object *root = fastp2p_profile_read(profile_path);
    const char *err = NULL;
    if (!root)
        return "无法读取现有配置";
    if (!get(root, "account") && !outdated)
        err = "本机没有登录账号";
    if (!err) {
        json_object *n = get(root, "network");
        if (json_object_is_type(n, json_type_object))
            json_object_object_del(n, "Token");
        json_object_object_del(root, "account");
        json_object_object_del(root, TOKEN_CHOSEN);
        forget_network(root);
        if (persist(profile_path, root))
            err = "无法保存配置";
        else
            metadata(root);
    }
    json_object_put(root);
    return err;
}

/* The updater undoes an update whose service does not log in with the settings
 * it had. It is a program of the earlier version, so the token must still work
 * until it is satisfied and takes its journal away. */
static int update_unconfirmed(void) {
    char own[4096], journal[4200];
    if (fp_update_own_path(own, sizeof(own)))
        return 0; /* no updater without a path either */
    snprintf(journal, sizeof(journal), "%s.pending", own); /* the core's own updater */
    if (exists(journal))
        return 1;
    char *name = strrchr(own, '/');
#ifdef _WIN32
    char *last = strrchr(own, '\\');
    if (!name || (last && last > name))
        name = last;
#endif
    if (!name)
        return 0;
    *name = 0;
    snprintf(journal, sizeof(journal), "%s/.fastpeer-state/pending", own);
    return exists(journal);
}

/* Takes two steps while a client runs: the main loop ends it first. */
static void retire_token(fastp2p_client *c) {
    uint64_t now = op_monotonic_ns();
    if (!outdated || now < next_retire)
        return;
    next_retire = now + SEC;
    if (update_unconfirmed() || (wanted && intent(0)) || c)
        return;
    if (!sign_out())
        fputs("The saved token of the FastPeer gateway was removed: sign in with an account.\n", stderr);
    next_sample = 0;
}

static const char *configure(json_object *q) {
    if (wanted)
        return "请先断开连接，再修改配置";
    const char *h = str(q, "host"), *t = str(q, "token"), *node = str(q, "node");
    if (*node && (!valid_node(node) || !*t))
        return "节点名无效";
    json_object *who = get(q, "account");
    const char *site = str(who, "site"), *provider = str(who, "provider"), *label = str(who, "label");
    if (who && (!*node || !*site || strlen(site) > 256 || strlen(provider) > 32 || strlen(label) > 320))
        return "账号信息无效";
    json_object *p = get(q, "port");
    if (!valid_host(h) || !json_object_is_type(p, json_type_int) || json_object_get_int64(p) < 1 ||
        json_object_get_int64(p) > 65535)
        return "服务器主机或端口无效";
    int num = json_object_get_int(p);
    if (*t && (strlen(t) != 16 || *t == '0' || strspn(t, "0123456789") != 16))
        return "Token 格式无效";
    if (machine && fastp2p_runtime_prepare(profile_path)) return "服务配置权限无效";
    json_object *root = fastp2p_profile_read(profile_path);
    if (!root && exists(profile_path))
        return "无法读取现有配置";
    if (!root) {
        root = json_object_new_object();
        json_object_object_add(root, "product", json_object_new_string("fastp2p"));
    }
    json_object *n = get(root, "network");
    int old_port=json_object_get_int(get(n,"ServerPort"));
    int changed=strcmp(str(n,"ServerHost"),h) || num!=(old_port?old_port:27183);
    if (!*t && (changed || !json_object_get_uint64(get(n,"Token")))) {
        json_object_put(root);return "请为此服务器输入 Token";
    }
    if (!json_object_is_type(n, json_type_object)) {
        n = json_object_new_object();
        json_object_object_add(root, "network", n);
    }
    if (changed) {
        /* Do not carry a previous gateway's private CA or rollback copy across endpoints. */
        json_object_object_del(root, "CACertFile");
        json_object_object_del(root, "CACertBuiltin");
        json_object_object_del(root, "_fastp2pManaged");
        if (fastp2p_builtin_ca(h, (unsigned)num))
            json_object_object_add(root, "CACertBuiltin",
                                   json_object_new_string(fastp2p_builtin_ca_hash()));
    }
    json_object_object_add(n, "ServerHost", json_object_new_string(h));
    json_object_object_add(n, "ServerPort", json_object_new_int(num));
    if (*t) {
        json_object_object_add(n, "Token", json_object_new_string(t));
        /* Another token may mean another network, even at the same gateway. */
        if (who || get(root, "account"))
            forget_network(root);
        json_object_object_del(root, "account");
        json_object_object_del(root, TOKEN_CHOSEN);
        if (!who)
            json_object_object_add(root, TOKEN_CHOSEN, json_object_new_boolean(1));
    }
    if (who) {
        json_object *a = json_object_new_object();
        add_text(a, "site", site);
        add_text(a, "provider", provider);
        add_text(a, "label", label);
        json_object_object_add(root, "account", a);
    }
    if (*node) {
        /* An account login settled the name; the gateway admits no other. */
        json_object_object_add(n, "Node", json_object_new_string(node));
        json_object_object_del(n, "AutoNode");
        json_object_object_del(n, "NodeHint");
    }
    int bad = fp_config_validate_json(json_object_to_json_string_ext(root, JSON_C_TO_STRING_PLAIN));
    const char *err = bad ? "配置无效" : NULL;
    if (!err && (intent(0) || persist(profile_path, root)))
        err = "无法保存配置";
    if (!err)
        metadata(root);
    json_object_put(root);
    return err;
}
static void drop(session *s) {
    if (s->fd != OP_INVALID_SOCKET)
        op_close(s->fd);
    free(s->output);
    OPENSSL_cleanse(s, sizeof(*s));
    s->fd = OP_INVALID_SOCKET;
}
static void queue(session *s, const char *line) {
    size_t n = strlen(line);
    s->output = malloc(n + 2);
    if (!s->output) {
        drop(s);
        return;
    }
    memcpy(s->output, line, n);
    s->output[n] = '\n';
    s->length = n + 1;
    s->offset = 0;
    s->deadline = op_monotonic_ns() + 3 * SEC;
}

/* Sign in to an account with the device key the gateway checks. Only the
 * login site's messages are signed: each starts with its own heading, which
 * the gateway's enrollment proof ("FastPeer enrollment v2") never does. An
 * empty message only asks for the public key, which the messages contain. The
 * key is created here if the device has none yet, as on a first gateway login. */
static const char *login_sign(session *s, json_object *q) {
    static const char *headings[] = {"FastP2P login v1\n", "FastP2P logout v1\n",
                                     "FastP2P vouch v1\n"};
    json_object *m = get(q, "message");
    if (m && !json_object_is_type(m, json_type_string))
        return "不支持签名这条消息";
    const char *msg = m ? json_object_get_string(m) : "";
    size_t n = m ? (size_t)json_object_get_string_len(m) : 0;
    int known = !n;
    for (size_t i = 0; i < sizeof(headings) / sizeof(*headings); i++)
        known |= !strncmp(msg, headings[i], strlen(headings[i]));
    if (!known || n > 1024 || strlen(msg) != n) /* no NUL inside either */
        return "不支持签名这条消息";
    if (machine && fastp2p_runtime_prepare(profile_path))
        return "服务配置权限无效";
    const char *path = getenv("FASTPEER_RELAY_IDENTITY");
    char local[sizeof(profile_path) + 16];
    if (!path || !*path) {
        snprintf(local, sizeof(local), "%s.relay-id", profile_path);
        path = local;
    }
    EVP_PKEY *key = fp_enroll_open(path);
    uint8_t pub[32], sig[64];
    size_t len = sizeof(pub);
    int ok = key && EVP_PKEY_get_raw_public_key(key, pub, &len) == 1 && len == sizeof(pub) &&
             (!n || fp_enroll_sign(key, (const uint8_t *)msg, n, sig));
    EVP_PKEY_free(key);
    if (!ok)
        return "无法读取本机设备密钥";
    char hex[2 * sizeof(sig) + 1];
    json_object *reply = json_object_new_object();
    json_object_object_add(reply, "ok", json_object_new_boolean(1));
    for (size_t i = 0; i < sizeof(pub); i++)
        snprintf(hex + 2 * i, 3, "%02x", pub[i]);
    json_object_object_add(reply, "key", json_object_new_string(hex));
    if (n) {
        for (size_t i = 0; i < sizeof(sig); i++)
            snprintf(hex + 2 * i, 3, "%02x", sig[i]);
        json_object_object_add(reply, "signature", json_object_new_string(hex));
    }
    queue(s, json_object_to_json_string_ext(reply, JSON_C_TO_STRING_PLAIN));
    json_object_put(reply);
    return NULL;
}
static void sample(fastp2p_client *c) {
    static const char *states[] = {"stopped", "connecting", "online", "reconnecting"};
    json_object *o = json_object_new_object(), *v = json_object_new_object();
    json_object_object_add(o, "ok", json_object_new_boolean(1));
    json_object_object_add(o, "status", v);
    if (switching)
        c = NULL;
    const char *state = failed   ? "failed"
                        : c      ? states[fastp2p_client_state(c)]
                        : wanted ? "connecting"
                                 : "stopped";
    json_object_object_add(v, "state", json_object_new_string(state));
    if (*fp_release_tag()) json_object_object_add(v, "releaseTag", json_object_new_string(fp_release_tag()));
    json_object_object_add(v, "wanted", json_object_new_boolean(wanted));
    json_object_object_add(v, "signedOut", json_object_new_boolean(!configured));
    if (c)
        json_object_object_add(v, "node", json_object_new_string(fastp2p_client_node(c)));
    json_object_object_add(v, "canPing", json_object_new_boolean(1));
    fp_ui_add_network_status(c, v);
    json_object_object_add(v, "mode", json_object_new_string(no_tun ? "no-tun" : "tun"));
    json_object_object_add(v, "socksListening", json_object_new_boolean(c && no_tun));
    /* Serialize the public view before adding any operator-only metadata. */
    json_object_object_add(v, "readOnly", json_object_new_boolean(1));
#ifdef _WIN32
    if (machine && status_server != OP_INVALID_SOCKET && !owner_sid)
        json_object_object_add(v, "claimable", json_object_new_boolean(1));
#endif
    if (failed || rejected)
        json_object_object_add(v, "error", json_object_new_string(
            rejected ? "网关拒绝登录，请联系管理员" : "客户端无法启动，请联系管理员"));
    char *view = strdup(json_object_to_json_string_ext(o, JSON_C_TO_STRING_PLAIN));
    json_object_object_add(v, "readOnly", json_object_new_boolean(0));
    fp_ui_add_site_details(c, v);
    json_object_object_add(v, "socksPort", json_object_new_int(socks_port));
    json_object_object_add(v, "host", json_object_new_string(host));
    json_object_object_add(v, "port", json_object_new_int(port));
    json_object_object_add(v, "configured", json_object_new_boolean(configured));
    if (account)
        json_object_object_add(v, "account", json_object_get(account));
    forward_status(c, v);
    if (failed || rejected)
        json_object_object_add(
            v, "error",
            json_object_new_string(access_failed ? "无法启动本机 SOCKS5，请检查端口或切回 TUN"
                                            : rejected && account ? "本机已退出账号，或账号已停用，请重新登录"
                                            : rejected ? "网关拒绝登录，请检查 Token 和服务器地址"
                                            : "客户端无法启动，请检查配置和服务日志"));
    char *full = strdup(json_object_to_json_string_ext(o, JSON_C_TO_STRING_PLAIN));
    if (full && view && (!snapshot[0] || strcmp(snapshot[0], full))) {
        free(snapshot[0]);
        free(snapshot[1]);
        snapshot[0] = full;
        snapshot[1] = view;
        ++generation;
    } else {
        free(full);
        free(view);
    }
    json_object_put(o);
}
static void request(session *s, fastp2p_client *c) {
    json_tokener *parser = json_tokener_new();
    if (!parser) {
        drop(s);
        return;
    }
    json_tokener_set_flags(parser, JSON_TOKENER_STRICT | JSON_TOKENER_VALIDATE_UTF8);
    json_object *q = json_tokener_parse_ex(parser, s->input, (int)s->used);
    const char *cmd = str(q, "op"), *err = NULL;
    if (!strcmp(cmd, "watch")) {
        s->watch = 1;
        next_sample = 0;
    } else if (!strcmp(cmd, "ping")) {
        const char *peer = str(q, "peer");
        int all = json_object_is_type(get(q, "all"), json_type_boolean) &&
                  json_object_get_boolean(get(q, "all"));
        err = (all == !!*peer) ? "请选择单个节点或全部节点" : fp_ui_ping(c, peer);
        next_sample = 0;
    } else if (!strcmp(cmd, "status")) {
        sample(c);
        const char *line = snapshot[s->read_only];
        json_object *reply = line ? json_tokener_parse(line) : NULL;
        if (reply) {
            int count = 0;
            for (int i = 0; i < SLOTS; i++)
                count += slots[i].watch;
            json_object_object_add(reply, "watchers", json_object_new_int(count));
            queue(s, json_object_to_json_string_ext(reply, JSON_C_TO_STRING_PLAIN));
            json_object_put(reply);
        }
    }
#ifdef _WIN32
    else if (!strcmp(cmd, "claim"))
        err = claim(s);
#endif
    else if (s->read_only)
        err = "只读模式，当前账户不能修改连接或配置";
    else if (!strcmp(cmd, "forward"))
        err = change_forward(c, q);
    else if (!strcmp(cmd, "nodeMaintenance") && c) {
        err = fp_ui_node_maintenance(c, str(q, "peer"), str(q, "action"));
        next_sample = 0;
    } else if (!strcmp(cmd, "nodeTrace") && c) {
        json_object *reply = json_object_new_object();
        json_object_object_add(reply, "ok", json_object_new_boolean(1));
        fp_ui_node_trace(c, reply);
        queue(s, json_object_to_json_string_ext(reply, JSON_C_TO_STRING_PLAIN));
        json_object_put(reply);
    } else if (!strcmp(cmd, "setMode"))
        err = set_mode(q, c != NULL);
    else if (!strcmp(cmd, "configure"))
        err = c ? "请先断开连接，再修改配置" : configure(q);
    else if (!strcmp(cmd, "signOut"))
        err = c ? "请先断开连接，再修改配置" : sign_out();
    else if (!strcmp(cmd, "loginSign"))
        err = login_sign(s, q);
    else if (!strcmp(cmd, "disconnect")) {
        if (intent(0))
            err = "无法保存断开状态";
    } else if (!strcmp(cmd, "connect")) {
        if (!configured)
            err = "尚未登录，请先登录账号";
        else if (intent(1))
            err = "无法保存连接状态";
    } else
        err = "不支持的本机命令";
    if (!s->watch && !s->output) {
        json_object *reply = json_object_new_object();
        json_object_object_add(reply, "ok", json_object_new_boolean(!err));
        if (err)
            json_object_object_add(reply, "error", json_object_new_string(err));
        queue(s, json_object_to_json_string_ext(reply, JSON_C_TO_STRING_PLAIN));
        json_object_put(reply);
    }
    json_object_put(q);
    json_tokener_free(parser);
    OPENSSL_cleanse(s->input, sizeof(s->input));
    s->used = 0;
}

#ifdef _WIN32
static int wide(const char *s, WCHAR *w, int n) {
    return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, w, n) > 0;
}
/* AF_UNIX requires write access even to query status. Never inherit a grant
 * from the directory on the management socket. Bind first, then set the
 * socket's own DACL before listen; do not follow the NTFS reparse point.
 * SetSecurityInfo reads the old descriptor too, so READ_CONTROL is needed. */
static int windows_acl(const char *name, int view) {
    WCHAR path[256];
    if (!wide(name, path, 256))
        return -1;
    BYTE sid[3][SECURITY_MAX_SID_SIZE];
    WELL_KNOWN_SID_TYPE types[] = {WinLocalSystemSid, WinBuiltinAdministratorsSid, WinBuiltinUsersSid};
    EXPLICIT_ACCESSW entries[4] = {0};
    int count = 3;
    for (int i = 0; i < 3; ++i) {
        DWORD size = sizeof(sid[i]);
        if (i == 2 && !view) {
            WCHAR computer[MAX_COMPUTERNAME_LENGTH + 1], group[128], domain[256];
            DWORD len = MAX_COMPUTERNAME_LENGTH + 1, ds = 256;
            SID_NAME_USE use;
            if (!GetComputerNameW(computer, &len))
                return -1;
            swprintf(group, 128, L"%ls\\FastPeer Operators", computer);
            if (!LookupAccountNameW(NULL, group, sid[i], &size, domain, &ds, &use)) {
                if (GetLastError() != ERROR_NONE_MAPPED)
                    return -1;
                count = 2; /* Optional local group does not exist. */
                break;
            }
            if (use != SidTypeAlias)
                return -1;
        } else if (!CreateWellKnownSid(types[i], NULL, sid[i], &size))
            return -1;
        entries[i].grfAccessPermissions = i < 2 ? FILE_ALL_ACCESS : FILE_GENERIC_READ | FILE_GENERIC_WRITE;
        entries[i].grfAccessMode = GRANT_ACCESS;
        entries[i].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entries[i].Trustee.ptstrName = (LPWSTR)sid[i];
    }
    if (!view && owner_sid) {
        entries[count].grfAccessPermissions = FILE_GENERIC_READ | FILE_GENERIC_WRITE;
        entries[count].grfAccessMode = GRANT_ACCESS;
        entries[count].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entries[count++].Trustee.ptstrName = (LPWSTR)owner_sid;
    }
    PACL acl = NULL;
    if (SetEntriesInAclW(count, entries, NULL, &acl) != ERROR_SUCCESS)
        return -1;
    HANDLE h = CreateFileW(path, READ_CONTROL | WRITE_DAC, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    int ok = h != INVALID_HANDLE_VALUE &&
             SetSecurityInfo(h, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION |
                             PROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, acl, NULL) == ERROR_SUCCESS;
    if (h != INVALID_HANDLE_VALUE)
        CloseHandle(h);
    LocalFree(acl);
    return ok ? 0 : -1;
}
static int socket_acl(void) {
    return machine ? windows_acl(endpoint, 0) : 0;
}
/* The owner file holds one SID string. Only the service writes it, next to
 * the profile, where only SYSTEM and administrators may write. */
static void load_owner(void) {
    if (owner_sid) {
        LocalFree(owner_sid);
        owner_sid = NULL;
    }
    char text[200] = {0};
    FILE *f = fopen(owner_path, "rb");
    if (!f)
        return;
    size_t n = fread(text, 1, sizeof(text) - 1, f);
    fclose(f);
    while (n && (text[n - 1] == '\n' || text[n - 1] == '\r' || text[n - 1] == ' '))
        text[--n] = 0;
    PSID sid = NULL;
    if (n && ConvertStringSidToSidA(text, &sid) && IsValidSid(sid))
        owner_sid = sid;
    else if (sid)
        LocalFree(sid);
}
static int interactive_process(DWORD pid) {
    DWORD session = 0, console = WTSGetActiveConsoleSessionId();
    return console != 0xFFFFFFFF && console && ProcessIdToSessionId(pid, &session) && session == console;
}
/* Returns the account SID of the process at the other end, or NULL. */
static PSID peer_sid(op_socket fd, DWORD *pid) {
    DWORD bytes = 0;
    ULONG id = 0;
    /* Windows fills in the PID but leaves the returned byte count at 0. */
    if (WSAIoctl(fd, SIO_AF_UNIX_GETPEERPID, NULL, 0, &id, sizeof(id), &bytes, NULL, NULL) || !id)
        return NULL;
    *pid = id;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, id), token = NULL;
    if (!process)
        return NULL;
    /* TOKEN_USER holds a pointer: an unaligned byte buffer fails with
     * ERROR_NOACCESS. */
    union {
        TOKEN_USER user;
        BYTE raw[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    } buffer;
    DWORD size = 0;
    PSID copy = NULL;
    if (OpenProcessToken(process, TOKEN_QUERY, &token) &&
        GetTokenInformation(token, TokenUser, &buffer, sizeof(buffer), &size)) {
        PSID sid = buffer.user.User.Sid;
        DWORD length = GetLengthSid(sid);
        if (IsValidSid(sid) && !IsWellKnownSid(sid, WinLocalSystemSid) &&
            !IsWellKnownSid(sid, WinLocalServiceSid) && !IsWellKnownSid(sid, WinNetworkServiceSid) &&
            (copy = LocalAlloc(LPTR, length)) && !CopySid(length, copy, sid)) {
            LocalFree(copy);
            copy = NULL;
        }
    }
    if (token)
        CloseHandle(token);
    CloseHandle(process);
    return copy;
}
static const char *claim(session *s) {
    if (!machine || status_server == OP_INVALID_SOCKET)
        return "不支持的本机命令";
    DWORD pid = 0;
    PSID sid = peer_sid(s->fd, &pid);
    if (!sid)
        return "无法确认当前账户";
    const char *err = NULL;
    LPSTR text = NULL;
    if (owner_sid)
        err = EqualSid(owner_sid, sid) ? NULL : "这台电脑已有其他账户管理 FastPeer，当前账户只能查看";
    else if (!interactive(pid))
        err = "只有在这台电脑本地桌面登录的账户可以成为管理者";
    else if (!ConvertSidToStringSidA(sid, &text))
        err = "无法记录管理者";
    else {
        char temp[sizeof(owner_path) + 4];
        snprintf(temp, sizeof(temp), "%s.new", owner_path);
        FILE *f = fopen(temp, "wb");
        int ok = f && fputs(text, f) >= 0;
        if (f && fclose(f))
            ok = 0;
        if (!ok || !MoveFileExA(temp, owner_path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            DeleteFileA(temp);
            err = "无法记录管理者";
        } else {
            owner_sid = sid;
            sid = NULL;
            if (windows_acl(endpoint, 0))
                err = "无法更新本机控制接口的权限";
            next_sample = 0;
        }
    }
    if (text)
        LocalFree(text);
    if (sid)
        LocalFree(sid);
    return err;
}
static int open_status_socket(void) {
    /* Both paths are owned by the same service lock. Private --socket
     * instances must never create or remove a public sibling. */
    struct sockaddr_un addr = {0};
    const char *base = strrchr(endpoint, '\\');
    if (!base || strcmp(base + 1, "control.sock"))
        return -1;
    addr.sun_family = AF_UNIX;
    size_t prefix = (size_t)(base + 1 - endpoint);
    memcpy(addr.sun_path, endpoint, prefix);
    memcpy(addr.sun_path + prefix, "status.sock", sizeof("status.sock"));
    if (unlink(addr.sun_path) && errno != ENOENT)
        return -1;
    op_socket fd = op_socket_open(AF_UNIX, SOCK_STREAM, 0);
    if (fd == OP_INVALID_SOCKET)
        return -1;
    if (op_bind(fd, (struct sockaddr *)&addr, sizeof(addr))) {
        op_close(fd);
        return -1;
    }
    if (windows_acl(addr.sun_path, 1) || op_listen(fd, SLOTS)) {
        op_close(fd);
        unlink(addr.sun_path);
        return -1;
    }
    strcpy(status_endpoint, addr.sun_path);
    status_server = fd;
    return 0;
}
#else
static int socket_acl(void) {
    struct group *g = machine ? getgrnam(
#ifdef __APPLE__
                                    "admin"
#else
                                    "fastpeer"
#endif
                                    )
                              : NULL;
    operator_group = g ? g->gr_gid : (gid_t)-1;
    if (g && chown(endpoint, (uid_t)-1, operator_group))
        return -1;
#if defined(__linux__) && !defined(__ANDROID__)
    /* Only the system daemon offers a public, read-only status API. */
    if (machine)
        return chmod(endpoint, 0666);
#endif
    return chmod(endpoint, g ? 0660 : 0600);
}
#endif
enum access_level { DENY, VIEW, OPERATE };
static enum access_level peer_access(op_socket fd) {
#if defined(__linux__) && !defined(__ANDROID__)
    struct ucred peer;
    socklen_t len = sizeof(peer);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) || len != sizeof(peer) ||
        peer.uid == (uid_t)-1 || peer.gid == (gid_t)-1)
        return DENY;
    if (!machine)
        return peer.uid == geteuid() || !peer.uid ? OPERATE : DENY;
    if (!peer.uid)
        return OPERATE;
    if (operator_group == (gid_t)-1)
        return VIEW;
    if (peer.gid == operator_group)
        return OPERATE;
#ifdef SO_PEERGROUPS
    /* Kernel snapshot at connect time. Do not trust a supplied UID, a recycled
     * PID in /proc, or the account database instead of actual process groups. */
    gid_t groups[64];
    len = sizeof(groups);
    gid_t *ids = groups;
    int rc = getsockopt(fd, SOL_SOCKET, SO_PEERGROUPS, ids, &len);
    if (rc && errno == ERANGE && len > sizeof(groups) && len <= 65536 * sizeof(gid_t)) {
        ids = malloc(len);
        if (!ids)
            return VIEW;
        rc = getsockopt(fd, SOL_SOCKET, SO_PEERGROUPS, ids, &len);
    }
    int member = 0;
    if (!rc)
        for (size_t i = 0; i < len / sizeof(gid_t); i++)
            if (ids[i] == operator_group) {
                member = 1;
                break;
            }
    if (ids != groups)
        free(ids);
    if (member)
        return OPERATE;
#endif
    return VIEW;
#elif defined(__APPLE__)
    uid_t uid;
    gid_t gid;
    if (getpeereid((int)fd, &uid, &gid))
        return DENY;
    if (uid == geteuid() || !uid)
        return OPERATE;
    if (operator_group == (gid_t)-1)
        return DENY;
    if (gid == operator_group)
        return OPERATE;
    struct passwd *pw = getpwuid(uid);
    int groups[256], n = 256;
    if (!pw || getgrouplist(pw->pw_name, (int)gid, groups, &n))
        return DENY;
    for (int i = 0; i < n; i++)
        if ((gid_t)groups[i] == operator_group)
            return OPERATE;
    return DENY;
#else
    (void)fd;
    return OPERATE; /* The socket ACL restricts these platforms to operators. */
#endif
}
int fp_ui_begin(const char *profile, const char *path, int system) {
    struct sockaddr_un addr = {0};
    char lockpath[160];
    if (!profile || strlen(profile) >= sizeof(profile_path) || !path ||
        strlen(path) >= sizeof(addr.sun_path) || op_platform_init())
        return -1;
    machine = system;
    snprintf(profile_path, sizeof(profile_path), "%s", profile);
    snprintf(intent_path, sizeof(intent_path), "%s.ui-state", profile);
    snprintf(lockpath, sizeof(lockpath), "%s.lock", path);
#ifdef _WIN32
    snprintf(owner_path, sizeof(owner_path), "%s.owner", profile);
    if (machine)
        load_owner();
    WCHAR w[256];
    if (!wide(lockpath, w, 256))
        return -1;
    lock = CreateFileW(w, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                       NULL);
    if (lock == INVALID_HANDLE_VALUE)
        return -1;
#else
    char parent[sizeof(addr.sun_path)];
    snprintf(parent, sizeof(parent), "%s", path);
    char *sep = strrchr(parent, '/');
    if (!sep || sep == parent)
        return -1;
    *sep = 0;
    struct stat st;
    if (stat(parent, &st) || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 0022))
        return -1;
    lock = open(lockpath, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (lock < 0 || flock(lock, LOCK_EX | LOCK_NB))
        goto fail;
    if (!lstat(path, &st) && (!S_ISSOCK(st.st_mode) || st.st_uid != geteuid()))
        goto fail;
#endif
    /* A live instance holds the lock, so only a stale pathname can remain. */
    if (unlink(path) && errno != ENOENT)
        goto fail;
    server = op_socket_open(AF_UNIX, SOCK_STREAM, 0);
    if (server == OP_INVALID_SOCKET)
        goto fail;
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    if (op_bind(server, (struct sockaddr *)&addr, sizeof(addr)))
        goto fail;
    snprintf(endpoint, sizeof(endpoint), "%s", path);
    if (socket_acl() || op_listen(server, SLOTS))
        goto fail;
#ifdef _WIN32
    if (machine && open_status_socket())
        fputs("FastP2P read-only status socket unavailable.\n", stderr);
#endif
    for (int i = 0; i < SLOTS; i++)
        slots[i].fd = OP_INVALID_SOCKET;
    next_sample = next_poll = 0;
    json_object *r = fastp2p_profile_read(profile_path);
    metadata(r);
    json_object_put(r);
    r = fastp2p_profile_read(intent_path);
    wanted = configured && (r ? json_object_get_boolean(get(r, "connect")) : !exists(intent_path));
    /* Older state only contained "connect". Never silently open a proxy. */
    no_tun = !strcmp(str(r, "mode"), "no-tun");
    json_object *rules = get(r, "meshForwards");
    mesh_apps = json_object_is_type(rules, json_type_array) && app_count(rules) <= 64
                ? json_object_get(rules) : json_object_new_array();
    json_object *saved = get(r, "socksPort");
    socks_port = valid_port(saved) ? json_object_get_int(saved) : 1080;
    switching = access_failed = failed = 0;
    if (no_tun && !valid_port(saved)) {
        wanted = 0;
        failed = access_failed = 1;
    }
    json_object_put(r);
    next_retire = 0;
    retire_token(NULL);
    return 0;
fail:
    if (server != OP_INVALID_SOCKET) {
        op_close(server);
        server = OP_INVALID_SOCKET;
    }
    if (endpoint[0]) {
        unlink(endpoint);
        endpoint[0] = 0;
    }
#ifdef _WIN32
    if (lock != INVALID_HANDLE_VALUE) {
        CloseHandle(lock);
        lock = INVALID_HANDLE_VALUE;
    }
#else
    if (lock >= 0) {
        close(lock);
        lock = -1;
    }
#endif
    return -1;
}
int fp_ui_wanted(void) {
    return wanted;
}
void fp_ui_failed(void) {
    wanted = 0;
    failed = 1;
    next_sample = 0;
}
void fp_ui_tick(fastp2p_client *c, int wait) {
    if (server == OP_INVALID_SOCKET)
        return;
    if (c) {
        uint64_t now = op_monotonic_ns();
        if (now < next_poll)
            return;
        next_poll = now + 20000000;
    }
    retire_token(c);
    if (switching) {
        switching = 0;
        next_sample = 0;
    }
    if (previously_running != (c != NULL)) {
        if (!c) {
            json_object *root = fastp2p_profile_read(profile_path);
            remember_apps(get(root, "apps"));
            json_object_put(root);
        }
        next_sample = 0;
        previously_running = c != NULL;
    }
    op_pollfd f[SLOTS + 2];
    int map[SLOTS], count = 1;
    memset(f, 0, sizeof(f));
    f[0].fd = server;
    f[0].events = POLLIN;
#ifdef _WIN32
    if (status_server != OP_INVALID_SOCKET) {
        f[count].fd = status_server;
        f[count++].events = POLLIN;
    }
#endif
    const int listeners = count;
    int timeout = wait ? 1000 : 0, watching = 0;
    for (int i = 0; i < SLOTS; i++) {
        session *s = &slots[i];
        map[i] = -1;
        if (s->fd == OP_INVALID_SOCKET)
            continue;
        map[i] = count;
        f[count].fd = s->fd;
        f[count++].events = s->output ? POLLOUT : POLLIN;
        if (s->fd != OP_INVALID_SOCKET && s->watch)
            watching = 1;
    }
/* Never wait with unsent initial/changed state. */
#ifndef _WIN32
    if (wait) {
        timeout = -1;
        for (int i = 0; i < SLOTS; i++)
            if (slots[i].deadline) {
                timeout = 1000;
                break;
            }
        if (outdated)
            timeout = 1000;
    }
#endif
    if (watching && !next_sample)
        timeout = 0;
    op_poll(f, (unsigned)count, timeout);
    uint64_t now = op_monotonic_ns();
    for (int i = 0; i < SLOTS; i++) {
        session *s = &slots[i];
        if (s->fd == OP_INVALID_SOCKET)
            continue;
        short ev = f[map[i]].revents;
        if (ev & (POLLERR | POLLNVAL | POLLHUP) || (s->deadline && now >= s->deadline)) {
            drop(s);
            continue;
        }
        if (ev & POLLOUT && s->output) {
            op_ssize n = op_send(s->fd, s->output + s->offset, s->length - s->offset, MSG_NOSIGNAL);
            if (n <= 0) {
                drop(s);
                continue;
            }
            s->offset += (size_t)n;
            if (s->offset == s->length) {
                free(s->output);
                s->output = NULL;
                s->deadline = 0;
                if (!s->watch) {
                    drop(s);
                    continue;
                }
            }
        }
        if (ev & POLLIN && !s->output) {
            if (s->watch) {
                drop(s);
                continue;
            }
            op_ssize n = op_recv(s->fd, s->input + s->used, sizeof(s->input) - 1 - s->used, 0);
            if (n <= 0) {
                drop(s);
                continue;
            }
            s->used += (size_t)n;
            s->input[s->used] = 0;
            if (memchr(s->input, '\n', s->used))
                request(s, c);
            else if (s->used >= sizeof(s->input) - 1)
                drop(s);
        }
    }
    for (int listener = 0; listener < listeners; ++listener) {
        if (!(f[listener].revents & POLLIN))
            continue;
        op_socket fd = op_accept(f[listener].fd, NULL, NULL);
        if (fd != OP_INVALID_SOCKET) {
            /* The accepting listener fixes the role for this connection. */
            enum access_level access = listener == 0 ? peer_access(fd) : VIEW;
            /* Public watches must not consume all operator connections. */
            int limit = access == VIEW ? SLOTS - 2 : SLOTS;
            int i = 0;
            while (i < limit && slots[i].fd != OP_INVALID_SOCKET)
                i++;
            if (i == limit || access == DENY)
                op_close(fd);
            else {
                slots[i].fd = fd;
                slots[i].read_only = access == VIEW;
                slots[i].deadline = now + 3 * SEC;
            }
        }
    }
    int sampled = 0;
    for (int i = 0; i < SLOTS; i++) {
        session *s = &slots[i];
        if (s->fd == OP_INVALID_SOCKET || !s->watch || s->output)
            continue;
        if (!sampled && now >= next_sample) {
            sample(c);
            next_sample = c ? now + SEC : UINT64_MAX;
            sampled = 1;
        }
        if (snapshot[s->read_only] && s->sent != generation) {
            s->sent = generation;
            queue(s, snapshot[s->read_only]);
        }
    }
}
void fp_ui_close(void) {
    if (server == OP_INVALID_SOCKET)
        return;
    for (int i = 0; i < SLOTS; i++)
        drop(&slots[i]);
    op_close(server);
    server = OP_INVALID_SOCKET;
    unlink(endpoint);
    endpoint[0] = 0;
#ifdef _WIN32
    if (status_server != OP_INVALID_SOCKET) {
        op_close(status_server);
        status_server = OP_INVALID_SOCKET;
        unlink(status_endpoint);
        status_endpoint[0] = 0;
    }
    if (owner_sid) {
        LocalFree(owner_sid);
        owner_sid = NULL;
    }
    CloseHandle(lock);
    lock = INVALID_HANDLE_VALUE;
#else
    close(lock);
    lock = -1;
#endif
    free(snapshot[0]);
    free(snapshot[1]);
    snapshot[0] = snapshot[1] = NULL;
    remember_apps(NULL);
    json_object_put(mesh_apps);
    mesh_apps = NULL;
    managed_access = NULL;
}
