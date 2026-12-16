/* Linux control protocol tests. Real AF_UNIX credentials, isolated endpoint,
 * in-memory profile. No host group, network, system files or root required. */
#include <assert.h>
#include <grp.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
static struct group *no_group(const char *name) {
    assert(!strcmp(name, "fastpeer"));
    return NULL;
}
#define getgrnam no_group
#include "ui_control.c"
#undef getgrnam

#include "test-control-profile.h"

static int send_op(const char *op) {
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    strcpy(addr.sun_path, endpoint);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(fd >= 0 && !connect(fd, (struct sockaddr *)&addr, sizeof(addr)));
    /* Client-provided authorization claims must have no effect. */
    assert(dprintf(fd, "{\"op\":\"%s\",\"uid\":0,\"readOnly\":false,"
                       "\"host\":\"private.invalid\",\"port\":27183}\n", op) > 0);
    for (int i = 0; i < 4; i++)
        fp_ui_tick(NULL, 0);
    return fd;
}

static json_object *receive_reply(int fd) {
    char line[4096];
    ssize_t n = recv(fd, line, sizeof(line) - 1, MSG_DONTWAIT);
    assert(n > 0 && line[n - 1] == '\n');
    line[n] = 0;
    assert(!strstr(line, "\"Token\"") && !strstr(line, "\"token\""));
    json_object *reply = json_tokener_parse(line);
    assert(reply);
    return reply;
}

static void check_view(int fd, int viewer) {
    json_object *reply = receive_reply(fd), *s = get(reply, "status");
    assert(s && get(s, "state") && get(s, "peers"));
    assert(json_object_get_boolean(get(s, "readOnly")) == viewer);
    assert(!!get(s, "meshForward") == !viewer);
    assert(!!get(s, "forwards") == !viewer && !!get(s, "forwardRevision") == !viewer);
    if (viewer)
        assert(!get(s, "host") && !get(s, "port") && !get(s, "configured") && !get(s, "socksPort"));
    else
        assert(!strcmp(str(s, "host"), "private.invalid") && get(s, "configured"));
    json_object_put(reply);
}

static void command(const char *op, int allowed) {
    int fd = send_op(op);
    json_object *reply = receive_reply(fd);
    assert(json_object_get_boolean(get(reply, "ok")) == allowed);
    if (!allowed)
        assert(strstr(str(reply, "error"), "只读"));
    json_object_put(reply);
    close(fd);
}

int main(void) {
    char dir[] = "/tmp/fp-access-XXXXXX", path[108], lockfile[120];
    assert(mkdtemp(dir));
    snprintf(path, sizeof(path), "%s/control.sock", dir);
    snprintf(lockfile, sizeof(lockfile), "%s.lock", path);
    assert(!fp_ui_begin("test-profile", path, 1));
    struct stat st;
    assert(!stat(path, &st) && (st.st_mode & 0777) == 0666);
    assert(peer_access(-1) == DENY);
    int viewer = geteuid() != 0;
    int readers[SLOTS - 3];
    int watch = send_op("watch");
    check_view(watch, viewer);
    int fd = send_op("status");
    check_view(fd, viewer);
    close(fd);
    if (viewer) {
        command("configure", 0);
        command("forward", 0);
        command("setMode", 0);
        command("connect", 0);
        command("disconnect", 0);
        command("unknown", 0);
        assert(!writes && !fp_ui_wanted());
        /* Fill the public watch quota. Operators must still be able to act. */
        for (int i = 0; i < SLOTS - 3; i++) {
            readers[i] = send_op("watch");
            check_view(readers[i], 1);
        }
        fd = send_op("watch");
        char byte;
        assert(recv(fd, &byte, 1, MSG_DONTWAIT) == 0 || errno == ECONNRESET);
        close(fd);
    }
    /* Change the test operator group for subsequent connections only. */
    operator_group = getegid();
    fd = send_op("status");
    check_view(fd, 0);
    close(fd);
    command("connect", 1);
    assert(writes == 1 && fp_ui_wanted());
    check_view(watch, viewer);
    command("disconnect", 1);
    assert(writes == 2 && !fp_ui_wanted());
    check_view(watch, viewer);
#ifdef SO_PEERGROUPS
    gid_t ids[256];
    int n = getgroups(256, ids);
    for (int i = 0; i < n; i++) {
        if (ids[i] == getegid() || ids[i] == (gid_t)-1)
            continue;
        operator_group = ids[i];
        fd = send_op("status");
        check_view(fd, 0);
        close(fd);
        puts("PASS supplementary group");
        break;
    }
#endif
    if (viewer)
        for (int i = 0; i < SLOTS - 3; i++)
            close(readers[i]);
    close(watch);
    fp_ui_close();
    assert(!unlink(lockfile) && !rmdir(dir));
    puts(viewer ? "PASS viewer isolation, forged writes, operator, watch transitions"
                : "PASS root access");
    return 0;
}
