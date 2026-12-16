#include "fastp2p.h"
#include "identity_file.h"
#include "install.h"
#include "ui_control.h"
#include "config_sync.h"
#include "config_internal.h"
#include "notices.h"
#include "update.h"
#include "github_update.h"
#include "platform.h"
#include "sdwan.h"
#include "app_access.h"
#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <json-c/json.h>
#ifndef _WIN32
#include <unistd.h>
#ifdef __APPLE__
#include <sys/stat.h>
#endif
#endif

static volatile sig_atomic_t interrupted;
static int was_online;
static int managed_ui;
static char **control_argv;
static int config_start_failed;
#ifndef _WIN32
static uint64_t trial_deadline;
static int trial_expired(void) {
    return fp_update_in_trial() && op_monotonic_ns() >= trial_deadline;
}
#endif
static uint64_t cleanup_online_since, cleanup_next;
static void signal_stop(int sig) {
    (void)sig;
    interrupted = 1;
}
static void request_restart(void *user) {
    *(int *)user = 1;
}
static const char *beijing_stamp(void) {
    static char text[64];
    time_t now = time(NULL);
    int millis = 0;
#ifdef _WIN32
    SYSTEMTIME system_time;
    GetSystemTime(&system_time);
    millis = system_time.wMilliseconds;
#else
    struct timespec ts;
    if (!clock_gettime(CLOCK_REALTIME, &ts))
        millis = (int)(ts.tv_nsec / 1000000);
#endif
    time_t shifted = now + 8 * 3600;
    struct tm tm;
#ifdef _WIN32
    gmtime_s(&tm, &shifted);
#else
    gmtime_r(&shifted, &tm);
#endif
    snprintf(text, sizeof(text), "%04d-%02d-%02d %02d:%02d:%02d.%03d +0800",
             tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min,
             tm.tm_sec, millis);
    return text;
}
static char persisted_node[32];
static void event(fastp2p_client *c, const fastp2p_event *e, void *user) {
    (void)user;
    if (managed_ui && e->type == FASTP2P_EVENT_ERROR && !strcmp(e->message, "gateway rejected login"))
        fp_ui_login_result(1);
    static const char *types[] = {"state", "error", "tunnel", "forward", "heartbeat"};
    if (e->state == FASTP2P_ONLINE && e->type == FASTP2P_EVENT_STATE) {
        if (managed_ui) fp_ui_login_result(0);
        was_online = 1;
        fp_config_sync_online(fastp2p_client_public_port(c));
        cleanup_online_since=op_monotonic_ns();cleanup_next=0;
    } else if(e->type==FASTP2P_EVENT_STATE) {
        cleanup_online_since=cleanup_next=0;
    }
    json_object *j = json_object_new_object();
    json_object_object_add(j, "event", json_object_new_string(types[e->type]));
    json_object_object_add(j, "state", json_object_new_int(e->state));
    json_object_object_add(j, "id", json_object_new_uint64(e->id));
    json_object_object_add(j, "code", json_object_new_int(e->code));
    json_object_object_add(j, "message", json_object_new_string(e->message));
    json_object_object_add(j, "time", json_object_new_string(beijing_stamp()));
    puts(json_object_to_json_string_ext(j, JSON_C_TO_STRING_PLAIN));
    fflush(stdout);
    json_object_put(j);
}
static json_object *field(json_object *j, const char *name) {
    json_object *v = NULL;
    if (j)
        json_object_object_get_ex(j, name, &v);
    return v;
}
static const char *string(json_object *j, const char *name) {
    json_object *v = field(j, name);
    return v && json_object_is_type(v, json_type_string) ? json_object_get_string(v) : NULL;
}
static uint64_t number(json_object *j, const char *name) {
    json_object *v = field(j, name);
    return v && json_object_is_type(v, json_type_int) ? json_object_get_uint64(v) : 0;
}
static int integer(const char *s, uint64_t *value) {
    if (!s || !*s)
        return -1;
    for (const char *p = s; *p; ++p)
        if (*p < '0' || *p > '9')
            return -1;
    errno = 0;
    char *end;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno || *end)
        return -1;
    *value = (uint64_t)v;
    return 0;
}
static void usage(void) {
    puts("fastp2p --version                     print the client and ABI version\n"
         "fastp2p --install <16-digit token>    verify the gateway, install the client and start it at boot\n"
         "fastp2p --uninstall [--keep-config]   stop and remove the service (--keep-config keeps the profile)\n"
         "fastp2p setup-service                 install or update the service for the desktop interface; no token\n"
         "\n"
         "fastp2p run --config PATH --no-tun [--socks5 PORT]\n"
         "    [--forward-tcp PORT:PEER:PORT] [--forward-udp PORT:PEER:PORT]\n"
         "    [--allow-tcp NODE:PORT]   allow a named mesh peer to reach the same local TCP port\n"
         "    [--allow-udp NODE:PORT]   allow a named mesh peer to reach the same local UDP port\n"
         "Local permissions replace gateway service grants. Default SOCKS5 is 127.0.0.1:1080.\n"
         "PEER is an overlay IPv4 address or exact node name. --licenses prints notices.");
}
static int client_main(int argc, char **argv) {
    optind = 1;
    was_online = 0;
    if (argc == 2 && !strcmp(argv[1], "--release-tag")) {
        puts(*fp_release_tag() ? fp_release_tag() : "development");
        return 0;
    }
    if (argc == 2 && (!strcmp(argv[1], "--version") || !strcmp(argv[1], "-v"))) {
        printf("fastp2p %s ABI %u\n", fastp2p_version(), fastp2p_abi_version());
        return 0;
    }
    if (argc == 3 && !strcmp(argv[1], "--install")) {
#ifdef _WIN32
        int rv = fastp2p_service_install_token(argv[2]);
        return rv == 3 ? 0 : rv;
#else
        if (geteuid()) {
            fputs("fastp2p: --install needs root; re-run it with sudo.\n", stderr);
            return 1;
        }
        char *arguments[] = {"fastp2p", "install", "--token", argv[2], "--service", NULL};
        return fastp2p_install_command(5, arguments);
#endif
    }
    if (argc == 2 && !strcmp(argv[1], "--uninstall")) {
        char *arguments[] = {"fastp2p", "uninstall", NULL};
        return fastp2p_uninstall_command(2, arguments);
    }
    if (argc == 3 && !strcmp(argv[1], "--uninstall") && !strcmp(argv[2], "--keep-config")) {
        char *arguments[] = {"fastp2p", "uninstall", "--keep-config", NULL};
        return fastp2p_uninstall_command(3, arguments);
    }
#ifndef _WIN32
    if (argc == 1) {
        usage();
        return 2;
    }
#endif
    if(argc==2&&!strcmp(argv[1],"--installer-abi")) {puts("2");return 0;}
    /* 1: setup-service and the local control endpoint for the desktop and terminal interfaces. */
    if (argc == 2 && !strcmp(argv[1], "--control-abi")) {
        puts("1");
        return 0;
    }
#ifdef __linux__
    if (argc == 2 && !strcmp(argv[1], "--root-service-abi")) {
        puts("1");
        return 0;
    }
#endif
#ifndef _WIN32
    if (argc == 2 && !strcmp(argv[1], "--service-executable")) {
        puts(FASTP2P_SYSTEM_BINARY);
        return 0;
    }
#endif
    if (argc == 2 && !strcmp(argv[1], "--check-sdwan")) {
        const char *error = fp_sdwan_check();
        if (error) {
            fprintf(stderr, "%s\n", error);
            return 1;
        }
        puts("SD-WAN dependencies verified");
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "--service-profile")) {
        char profile[4096];
        if (fastp2p_service_profile(profile)) return 1;
        puts(profile);
        return 0;
    }
    if(argc==4&&!strcmp(argv[1],"--relocate-profile"))return fastp2p_profile_relocate(argv[2],argv[3])?1:0;
    char **original_argv = control_argv ? control_argv : argv;
    if (argc == 2 && !strcmp(argv[1], "--licenses")) {
        return fwrite(fastp2p_notices, 1, sizeof(fastp2p_notices), stdout) == sizeof(fastp2p_notices) ? 0 : 1;
    }
    if (argc > 1 && !strcmp(argv[1], "install")) return fastp2p_install_command(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "setup-service")) return fastp2p_setup_service_command(argc, argv);
    if (argc == 5 && !strcmp(argv[1], "--apply-update")) {
        return fp_update_swap(argv[2], argv[3], argv[4]) ? 1 : 0;
    }
    if (argc > 1 && !strcmp(argv[1], "stop")) {
        char profile[4096]; const char *path = NULL;
        if (argc == 4 && !strcmp(argv[2], "--config")) path = argv[3];
        else if (argc != 2) return 2;
        if (!path) { if (fastp2p_default_profile(profile)) return 2; path = profile; }
        return fastp2p_stop_installed(path) ? 1 : 0;
    }
    if (argc > 1 && !strcmp(argv[1], "format")) {
        char profile[4096];
        const char *path = NULL;
        if (argc == 4 && !strcmp(argv[2], "--config")) path = argv[3];
        else if (argc != 2) return 2;
        if (!path) {
            if (fastp2p_default_profile(profile)) return 2;
            path = profile;
        }
        if (fastp2p_format_profile(path)) {
            fprintf(stderr, "Cannot rewrite %s as readable JSON\n", path);
            return 1;
        }
        printf("formatted %s\n", path);
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "run")) { --argc; ++argv; }
    const char *config_file = NULL, *host = NULL, *node = NULL, *ca = NULL;
    const char *identity_file = NULL;
    int explicit_node = 0;
    int background = 0, verify_start = 0, no_tun = 0;
    fp_access_config access_config = {0};
    fp_access *access = NULL;
    char default_profile[4096];
    uint64_t port = 0, public_port = 0, run_seconds = 0;
    static const struct option options[] = {{"config", required_argument, 0, 'c'},
                                            {"serverhost", required_argument, 0, 's'},
                                            {"node", required_argument, 0, 'n'},
                                            {"identity-file", required_argument, 0, 'i'},
                                            {"background", no_argument, 0, 'b'},
                                            {"cacert", required_argument, 0, 'a'},
                                            {"port", required_argument, 0, 'p'},
                                            {"publicipport", required_argument, 0, 'P'},
                                            {"run-seconds", required_argument, 0, 'r'},
                                            {"no-tun", no_argument, 0, 'T'},
                                            {"socks5", required_argument, 0, 'S'},
                                            {"forward-tcp", required_argument, 0, 'F'},
                                            {"forward-udp", required_argument, 0, 'U'},
                                            {"allow-tcp", required_argument, 0, 'I'},
                                            {"allow-udp", required_argument, 0, 'J'},
                                            {"verify-start", no_argument, 0, 'V'},
                                            {"version", no_argument, 0, 'v'},
                                            {"help", no_argument, 0, 'h'},
                                            {0, 0, 0, 0}};
    int opt;
    while ((opt = getopt_long_only(argc, argv, "", options, NULL)) != -1) {
        switch (opt) {
        case 'T': no_tun = 1; break;
        case 'I': case 'J':
            if (fp_access_allow(&access_config, opt == 'J', optarg)) {
                fputs("Invalid or duplicate permission. Use --allow-tcp or --allow-udp NODE:PORT.\n", stderr);
                return 2;
            }
            break;
        case 'S': case 'F': case 'U':
            if (fp_access_add(&access_config, opt == 'S' ? FP_ACCESS_SOCKS :
                              opt == 'F' ? FP_ACCESS_TCP : FP_ACCESS_UDP, optarg)) {
                fputs("Invalid or duplicate loopback rule. Use ports 1024-65535 and PORT:PEER:PORT for forwarding.\n", stderr);
                return 2;
            }
            break;
        case 'b': background = 1; break;
        case 'V': verify_start = 1; break;
        case 'c':
            config_file = optarg;
            break;
        case 's':
            host = optarg;
            break;
        case 'n':
            node = optarg;
            explicit_node = 1;
            break;
        case 'i':
            identity_file = optarg;
            break;
        case 'a':
            ca = optarg;
            break;
        case 'p':
            if (integer(optarg, &port) || !port || port > 65535)
                return 2;
            break;
        case 'P':
            if (integer(optarg, &public_port) || public_port > 65535)
                return 2;
            break;
        case 'r':
            if (integer(optarg, &run_seconds) || run_seconds > 86400 * 365)
                return 2;
            break;
        case 'v':
            printf("fastp2p %s ABI %u\n", fastp2p_version(), fastp2p_abi_version());
            return 0;
        case 'h':
            usage();
            return 0;
        default:
            usage();
            return 2;
        }
    }
    if ((!no_tun && (access_config.count || access_config.inbound_count)) ||
        (no_tun && (background || verify_start || managed_ui || !config_file))) {
        fputs("Use foreground run --config PATH --no-tun for local access rules.\n", stderr);
        return 2;
    }
    int managed_port = managed_ui ? fp_ui_socks_port() : 0;
    if (managed_port) {
        char spec[6];
        snprintf(spec, sizeof(spec), "%u", (unsigned)managed_port);
        if (fp_access_add(&access_config, FP_ACCESS_SOCKS, spec))
            return 2;
        no_tun = 1;
    }
    if (no_tun && !access_config.count && !access_config.inbound_count &&
        fp_access_add(&access_config, FP_ACCESS_SOCKS, "1080"))
        return 2;
    if (optind != argc) {
        usage();
        return 2;
    }
    errno = 0;
    if (!config_file && !host && !getenv("FASTP2P_TOKEN")) {
        if (fastp2p_default_profile(default_profile)) return 2;
        config_file = default_profile;
    }
    if (verify_start) {
        if (!config_file || host || explicit_node || ca || port || public_port ||
            identity_file || background || run_seconds) return 2;
        run_seconds = 25;
    }
    if (fastp2p_runtime_prepare(config_file)) {
        fputs("The system profile requires root and a private, root-owned configuration file.\n", stderr); return 1;
    }
    json_object *root = config_file ? fastp2p_profile_read(config_file) : json_object_new_object();
    if (errno == ERANGE || !root || !json_object_is_type(root, json_type_object)) {
        fputs("Invalid JSON configuration\n", stderr);
        config_start_failed = 1;
        if (root)
            json_object_put(root);
        return 2;
    }
    json_object *network = field(root, "network");
    uint64_t token = number(network, "Token");
    const char *env = verify_start ? NULL : getenv("FASTP2P_TOKEN");
    int managed_config = !verify_start && config_file && !host && !node && !ca && !port && !public_port && !env;
    if (env && integer(env, &token)) {
        fputs("Invalid FASTP2P_TOKEN\n", stderr);
        json_object_put(root);
        return 2;
    }
    if (!host)
        host = string(network, "ServerHost");
    if (!node)
        node = string(network, "Node");
    if (!port)
        port = number(network, "ServerPort");
    if (!public_port)
        public_port = number(network, "PublicIPPort");
    if (port > 65535 || public_port > 65535) {
        config_start_failed = 1;
        json_object_put(root);
        return 2;
    }
    if (!network || !json_object_is_type(network, json_type_object)) {
        network = json_object_new_object();
        json_object_object_add(root, "network", network);
    }
    if (host)
        json_object_object_add(network, "ServerHost", json_object_new_string(host));
    if (node)
        json_object_object_add(network, "Node", json_object_new_string(node));
    if (explicit_node)
        json_object_object_add(network, "AutoNode", json_object_new_boolean(!*node));
    if (port)
        json_object_object_add(network, "ServerPort", json_object_new_uint64(port));
    if (public_port)
        json_object_object_add(network, "PublicIPPort", json_object_new_uint64(public_port));
    fastp2p_client *client = NULL;
    fp_config_sync_bind(NULL,managed_config?config_file:NULL,root);
    int rv = fastp2p_client_create_json(json_object_to_json_string_ext(root, JSON_C_TO_STRING_PLAIN),
                                     env, ca, event, NULL, &client);
    if (rv) {
        fputs("Invalid client configuration (network, forward or SOCKS5 rule)\n", stderr);
        config_start_failed = 1;
        json_object_put(root);
        return 2;
    }
    fp_config_sync_bind(client,managed_config?config_file:NULL,root);
    fastp2p_client_set_config_path(client,managed_config?config_file:NULL);
    int restart_requested = 0;
    if (!verify_start)
        fastp2p_client_set_restart_handler(client, request_restart, &restart_requested);
    const char *configured_identity = string(network, "DeviceID");
    const char *effective_host = string(network, "ServerHost");
    if ((!configured_identity || !*configured_identity) &&
        op_cli_identity(client, identity_file, config_file,
                        effective_host && *effective_host ? effective_host : "127.0.0.1",
                        port ? (unsigned)port : 27183)) {
        fputs("Cannot read or save automatic node identity; check --identity-file and directory permissions\n", stderr);
        fastp2p_client_destroy(client);
        json_object_put(root);
        return 2;
    }
#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
#endif
    signal(SIGINT, signal_stop);
    if (!managed_ui && fastp2p_runtime_begin(config_file, background)) {
        fputs("Cannot open the FastP2P runtime log or start another service instance.\n", stderr);
        fastp2p_client_destroy(client); json_object_put(root); return 1;
    }
    signal(SIGTERM, signal_stop);
    if (no_tun && !fastp2p_runtime_stopping()) {
        access = fp_access_open(client, &access_config);
        if (!access) {
            if (managed_ui)
                fp_ui_access_failed();
            fputs("Cannot bind no-TUN loopback listeners. Check for a port conflict.\n", stderr);
            rv = FASTP2P_EIO;
            goto done;
        }
        if (managed_ui)
            fp_ui_set_access(access);
        for (unsigned i = 0; i < access_config.inbound_count; ++i)
            fprintf(stderr, "no-TUN inbound %s %u allowed from mesh node %s\n",
                    access_config.inbound[i].udp ? "UDP" : "TCP",
                    (unsigned)access_config.inbound[i].port, access_config.inbound[i].peer);
        for (unsigned i = 0; i < access_config.count; ++i) {
            const fp_access_rule *rule = &access_config.rules[i];
            fprintf(stderr, "no-TUN %s listening on 127.0.0.1:%u\n",
                    rule->kind == FP_ACCESS_SOCKS ? "SOCKS5" :
                    rule->kind == FP_ACCESS_TCP ? "TCP" : "UDP", (unsigned)rule->port);
        }
    }
    rv = fastp2p_runtime_stopping() ? 0 : fp_client_start(client, managed_ui);
    if (rv && !fastp2p_runtime_stopping())
        config_start_failed = 1;
    if (rv || fastp2p_runtime_stopping())
        goto done;
    fp_update_set_profile(managed_config ? config_file : NULL);
    time_t deadline = run_seconds ? time(NULL) + (time_t)run_seconds : 0;
    while (!interrupted && !fastp2p_runtime_stopping() && (!deadline || time(NULL) < deadline) &&
           fastp2p_client_state(client) != FASTP2P_STOPPED) {
        if (managed_ui) {
            fp_ui_tick(client, 0);
            if (!fp_ui_wanted()) break;
            if (managed_port != fp_ui_socks_port()) {
                rv = FP_CONFIG_RELOAD;
                break;
            }
        }
#ifndef _WIN32
        if (trial_expired()) { rv = FASTP2P_EIO; break; }
#endif
        fp_access_pump(access);
        rv = fastp2p_client_step(client, 10);
        if (!persisted_node[0] && fastp2p_client_state(client) == FASTP2P_ONLINE) {
            const char *assigned = fastp2p_client_node(client);
            if (assigned && *assigned && !fp_config_sync_persist_node(assigned)) {
                snprintf(persisted_node, sizeof(persisted_node), "%s", assigned);
                fprintf(stderr, "node name %s stored in the profile\n", assigned);
            }
        }
        if (rv)
            break;
        if (restart_requested) {
            rv = FP_CONFIG_RELOAD;
            break;
        }
        if (verify_start && was_online)
            break;
        fastp2p_runtime_tick();
        uint64_t now=op_monotonic_ns();
        if(!verify_start && cleanup_online_since && now-cleanup_online_since>=UINT64_C(5000000000) && now>=cleanup_next){
            fp_update_cleanup();cleanup_next=now+UINT64_C(5000000000);
        }
        if (fp_config_sync_tick()) {rv=FP_CONFIG_RELOAD;break;}
    }
    if ((!managed_ui || fp_ui_wanted()) && !was_online && !interrupted && !fastp2p_runtime_stopping() && rv != FP_CONFIG_RELOAD)
        rv = FASTP2P_EIO;
done:
    if (verify_start && !was_online)
        rv = FASTP2P_EIO;
    if (rv && rv != FP_CONFIG_RELOAD)
        fprintf(stderr, "Client failed (%d): %s\n", rv, fastp2p_client_last_error(client));
    fastp2p_client_destroy(client);
    if (managed_ui)
        fp_ui_set_access(NULL);
    fp_access_close(access);
    fp_update_set_profile(NULL);
    if (rv == FP_CONFIG_RELOAD && fastp2p_runtime_stopping())
        rv = 0;
    if (!managed_ui) fastp2p_runtime_end();
    if (!verify_start && fp_update_run_pending(original_argv))
        rv = FASTP2P_EIO;
    json_object_put(root);
    return rv;
}
static int client_loop(int argc,char **argv) {
    int result;
    do {
        config_start_failed = 0;
        result=client_main(argc,argv);
#ifndef _WIN32
        if (fp_update_in_trial() && result && result != FP_CONFIG_RELOAD) break;
#endif
        if ((config_start_failed || result == FASTP2P_EINVAL) && !interrupted && fp_config_sync_failed())
            result = FP_CONFIG_RELOAD;
    } while(result==FP_CONFIG_RELOAD && !interrupted && !fastp2p_runtime_stopping());
    fp_config_sync_close();
    return result==FP_CONFIG_RELOAD?0:result==2?2:result?1:0;
}

/* The host service stays alive when the network instance is stopped. The
 * explicit entry also starts with an empty profile for first-run enrollment. */
static int service_or_client(int argc, char **argv) {
    const char *profile = NULL, *endpoint = NULL;
    int explicit_control = argc == 6 && !strcmp(argv[1], "control") &&
                           !strcmp(argv[2], "--config") && !strcmp(argv[4], "--socket");
    char machine[4096];
    if (explicit_control) {
        profile = argv[3];
        endpoint = argv[5];
    } else {
        if (argc < 2 || (strcmp(argv[1], "run") && strcmp(argv[0], "service")))
            return client_loop(argc, argv);
        int background = 0;
        for (int i = 1; i < argc; i++) {
            if (!strcmp(argv[i], "--no-tun"))
                return client_loop(argc, argv);
            if (!strcmp(argv[i], "--background"))
                background = 1;
            if (!strcmp(argv[i], "--config") && i + 1 < argc)
                profile = argv[++i];
        }
        if (!background || !profile || fastp2p_service_profile(machine) ||
            !fastp2p_paths_equal(machine, profile))
            return client_loop(argc, argv);
    }
    int system = !explicit_control;
#ifdef _WIN32
    char socket_path[4096];
    if (system) {
        const char *base = getenv("ProgramFiles");
        if (!base || snprintf(socket_path, sizeof(socket_path), "%s\\fastpeer\\control.sock",
                              base) >= (int)sizeof(socket_path))
            return 1;
        endpoint = socket_path;
    }
#else
#ifdef __APPLE__
    if (system) {
        const char *dir = "/private/var/fastpeer";
        struct stat st;
        if ((mkdir(dir, 0755) && errno != EEXIST) || lstat(dir, &st) ||
            !S_ISDIR(st.st_mode) || st.st_uid != 0 || (st.st_mode & 0022)) {
            fputs("Unsafe or unavailable FastP2P control directory.\n", stderr);
            return 1;
        }
        endpoint = "/private/var/fastpeer/control.sock";
    }
#else
    if (system) {
        endpoint = "/var/run/fastpeer-control.sock";
        /* Units written before the local control service may mount /run
         * read-only (ProtectSystem=strict). Keep the tunnel running there,
         * as earlier releases did, and leave the tray and TUI unavailable. A
         * lock held by another instance still fails below. */
        if (access("/var/run", W_OK) && (errno == EROFS || errno == EACCES || errno == EPERM)) {
            fprintf(stderr, "/var/run is not writable (%s): running without the local control "
                            "endpoint. Run `fastp2p setup-service` to update the service unit.\n",
                    strerror(errno));
            return client_loop(argc, argv);
        }
    }
#endif
    signal(SIGPIPE, SIG_IGN);
#endif
    if (system && fastp2p_runtime_prepare(profile)) return 1;
    if (fp_ui_begin(profile, endpoint, system)) {
        fputs("Cannot open FastP2P local control endpoint. Check directory ownership, socket "
              "support and other instances.\n",
              stderr);
        return 1;
    }
    if (fastp2p_runtime_begin(profile, system)) {
        fp_ui_close();
        return 1;
    }
    signal(SIGTERM, signal_stop);
    signal(SIGINT, signal_stop);
    control_argv = explicit_control ? argv : NULL;
    managed_ui = 1;
    char *run[] = {argv[0], "run", "--config", (char *)profile, NULL};
    int failed = 0;
    while (!interrupted && !fastp2p_runtime_stopping()) {
#ifndef _WIN32
        if (trial_expired()) { failed = 1; break; }
#endif
        if (!fp_ui_wanted()) {
            fp_ui_tick(NULL, 1);
            continue;
        }
        persisted_node[0] = 0;
        int rc = client_loop(explicit_control ? 4 : argc, explicit_control ? run : argv);
#ifndef _WIN32
        if (rc && fp_update_in_trial()) { failed = 1; break; }
#else
        (void)rc;
#endif
        if (fp_ui_wanted() && !interrupted && !fastp2p_runtime_stopping()) {
            fp_ui_failed();
        }
    }
    fp_ui_close();
    fastp2p_runtime_end();
    managed_ui = 0;
    control_argv = NULL;
    return failed;
}

int main(int argc, char **argv) {
#ifndef _WIN32
    if (argc == 3 && !strcmp(argv[1], "--github-fetch"))
        return fp_github_fetch_child(argv[2]);
#endif
    // Candidate probes are offline. Never enroll, write a profile or open a control socket.
    if (argc == 3 && !strcmp(argv[1], "--check-update-profile")) {
        json_object *root = fastp2p_profile_read(argv[2]);
        if (!root) return 1;
        int invalid = fp_config_validate_json(json_object_to_json_string_ext(root, JSON_C_TO_STRING_PLAIN));
        json_object_put(root);
        if (invalid) return 1;
        puts(*fp_release_tag() ? fp_release_tag() : "development");
        return 0;
    }
    fastp2p_console_prepare(argc, argv);
#if !defined(_WIN32)
    if (argc == 1 || (argc == 2 && !strcmp(argv[1], "--no-service"))) {
        char token[17];
        if (fastp2p_name_token(argv[0], token) == 0) {
            char *install[] = {argv[0], "install", "--token", token,
                               argc == 2 ? argv[1] : NULL, NULL};
            return fastp2p_install_command(argc + 3, install);
        }
    }
#endif
#ifdef _WIN32
    if (argc == 1) {
        char token[17];
        int named = fastp2p_name_token(argv[0], token);
        if (named == -2)
            fastp2p_installer_ui_result(0, "fastp2p 安装失败",
                "文件名里有一串 16 位数字，但不是有效的安装密钥。\n\n"
                "请确认文件名包含网关控制台提供的 16 位数字（不以 0 开头），且没有被改名工具改动。");
        if (named == 0) {
            int rv = fastp2p_service_install_token(token);
            if (rv == 1)
                fputs("fastp2p could not request administrator approval.\n", stderr);
            return rv == 3 ? 0 : rv;
        }
    }
#endif
    if (argc > 1 && !strcmp(argv[1], "uninstall")) {
        return fastp2p_uninstall_command(argc, argv);
    }
    if (argc > 1 && !strcmp(argv[1], "service")) {
        char profile[4096];
        const char *path = NULL;
        for (int i = 2; i + 1 < argc; ++i)
            if (!strcmp(argv[i], "--config"))
                path = argv[i + 1];
        if (!path) {
            if (fastp2p_service_profile(profile))
                return 2;
            path = profile;
        }
        return fastp2p_service_dispatch(path, argc - 1, argv + 1, service_or_client);
    }
#ifndef _WIN32
    // Ignore probes, installers and other one-shot commands. Only an actual
    // client start can consume the trial or recover after a supervisor restart.
    if (argc == 1 || (argc > 1 && (!strcmp(argv[1], "run") || !strcmp(argv[1], "control") ||
        !strcmp(argv[1], "--config") || !strcmp(argv[1], "-c") || !strcmp(argv[1], "--background")))) {
        if (fp_update_begin_startup()) return fp_update_restore(argv) ? 1 : 0;
        if (fp_update_in_trial()) trial_deadline = op_monotonic_ns() + UINT64_C(90000000000);
    }
    int rc = service_or_client(argc, argv);
    if (rc && !interrupted && fp_update_in_trial()) return fp_update_restore(argv) ? 1 : 0;
    return rc;
#else
    return service_or_client(argc, argv);
#endif
}
