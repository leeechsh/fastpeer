/* Windows runner, elevated. No service installation, accounts or network.
 * Test real socket DACLs with an access token stripped of Administrators,
 * then exercise the protocol even as an administrator on the viewer socket. */
#include <assert.h>
#include "ui_control.c"
#include "test-control-profile.h"

static void check_acl(const char *path, HANDLE token, int can_write) {
    HANDLE file = CreateFileA(path, READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE |
                              FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    assert(file != INVALID_HANDLE_VALUE);
    PSECURITY_DESCRIPTOR sd = NULL;
    assert(GetSecurityInfo(file, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION |
                           OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION,
                           NULL, NULL, NULL, NULL, &sd) == ERROR_SUCCESS);
    CloseHandle(file);
    SECURITY_DESCRIPTOR_CONTROL control;
    DWORD revision;
    assert(GetSecurityDescriptorControl(sd, &control, &revision) && (control & SE_DACL_PROTECTED));
    GENERIC_MAPPING mapping = {FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS};
    PRIVILEGE_SET privileges;
    DWORD size = sizeof(privileges), granted = 0;
    BOOL allowed = FALSE;
    assert(AccessCheck(sd, token, FILE_WRITE_DATA, &mapping, &privileges, &size, &granted, &allowed));
    assert(!!allowed == can_write);
    LocalFree(sd);
}

static void check_viewer_rights(int operate) {
    HANDLE process, filtered, viewer;
    BYTE admins[SECURITY_MAX_SID_SIZE];
    DWORD n = sizeof(admins);
    assert(CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, admins, &n));
    SID_AND_ATTRIBUTES disabled = {admins, 0};
    assert(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &process));
    assert(CreateRestrictedToken(process, DISABLE_MAX_PRIVILEGE, 1, &disabled, 0, NULL, 0, NULL, &filtered));
    assert(DuplicateToken(filtered, SecurityImpersonation, &viewer));
    /* The token keeps this account's own SID, so an owner entry for it lets
     * the non-elevated token write to the control socket. */
    check_acl(endpoint, viewer, operate);
    check_acl(status_endpoint, viewer, 1);
    CloseHandle(viewer);
    CloseHandle(filtered);
    CloseHandle(process);
}

static SOCKET command(const char *path, const char *op) {
    struct sockaddr_un addr = {0};
    addr.sun_family = AF_UNIX;
    strcpy(addr.sun_path, path);
    SOCKET fd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(fd != INVALID_SOCKET && !connect(fd, (struct sockaddr *)&addr, sizeof(addr)));
    char line[256];
    int n = snprintf(line, sizeof(line), "{\"op\":\"%s\",\"uid\":0,\"readOnly\":false,"
                     "\"host\":\"private.invalid\",\"port\":27183}\n", op);
    assert(send(fd, line, n, 0) == n);
    return fd;
}

static void check_reply(SOCKET fd, int ok, int view) {
    char buf[4096];
    int used = 0;
    ULONGLONG deadline = GetTickCount64() + 3000;
    do {
        fp_ui_tick(NULL, 0);
        assert(GetTickCount64() < deadline);
        WSAPOLLFD p = {fd, POLLIN, 0};
        int ready = WSAPoll(&p, 1, 2);
        assert(ready >= 0);
        if (ready) {
            int n = recv(fd, buf + used, (int)sizeof(buf) - 1 - used, 0);
            assert(n > 0);
            used += n;
        }
    } while (!used || buf[used - 1] != '\n');
    buf[used] = 0;
    json_object *reply = json_tokener_parse(buf);
    assert(reply && get(reply, "ok") && json_object_get_boolean(get(reply, "ok")) == ok);
    assert(!strstr(buf, "\"Token\"") && !strstr(buf, "\"token\""));
    if (view >= 0) {
        json_object *s = get(reply, "status");
        assert(s && get(s, "peers") && get(s, "state"));
        assert(json_object_get_boolean(get(s, "readOnly")) == view);
        assert(!!get(s, "meshForward") == !view);
        assert(!!get(s, "forwards") == !view && !!get(s, "forwardRevision") == !view);
        if (view)
            assert(!get(s, "host") && !get(s, "port") && !get(s, "configured") && !get(s, "socksPort"));
        else
            assert(!strcmp(str(s, "host"), "private.invalid") && get(s, "configured"));
    } else if (!ok)
        assert(strstr(str(reply, "error"), "只读"));
    json_object_put(reply);
}
/* Sends op and returns the parsed reply. */
static json_object *ask(const char *path, const char *op) {
    SOCKET fd = command(path, op);
    char buf[4096];
    int used = 0;
    ULONGLONG deadline = GetTickCount64() + 3000;
    do {
        fp_ui_tick(NULL, 0);
        assert(GetTickCount64() < deadline);
        WSAPOLLFD p = {fd, POLLIN, 0};
        int ready = WSAPoll(&p, 1, 2);
        assert(ready >= 0);
        if (ready) {
            int n = recv(fd, buf + used, (int)sizeof(buf) - 1 - used, 0);
            assert(n > 0);
            used += n;
        }
    } while (!used || buf[used - 1] != '\n');
    buf[used] = 0;
    closesocket(fd);
    json_object *reply = json_tokener_parse(buf);
    assert(reply);
    return reply;
}
static void claim_as(const char *path, int ok, const char *error) {
    json_object *r = ask(path, "claim");
    if (json_object_get_boolean(get(r, "ok")) != ok || (error && !strstr(str(r, "error"), error)))
        fprintf(stderr, "unexpected claim reply: %s\n", json_object_to_json_string(r));
    assert(json_object_get_boolean(get(r, "ok")) == ok);
    if (error)
        assert(strstr(str(r, "error"), error));
    json_object_put(r);
}
static int claimable(const char *path) {
    json_object *r = ask(path, "status");
    int yes = json_object_get_boolean(get(get(r, "status"), "claimable"));
    json_object_put(r);
    return yes;
}
static int never(DWORD pid) {
    (void)pid;
    return 0;
}
static int always(DWORD pid) {
    (void)pid;
    return 1;
}
static void check_owner(const char *path, const char *status) {
    /* A fresh service has no owner; any account may view it and see that. */
    DeleteFileA("test-profile.owner");
    assert(!fp_ui_begin("test-profile", path, 1));
    check_viewer_rights(0);
    assert(claimable(status));
    interactive = never; /* remote desktops and services cannot claim */
    claim_as(status, 0, "本地桌面");
    assert(GetFileAttributesA("test-profile.owner") == INVALID_FILE_ATTRIBUTES);
    interactive = always;
    claim_as(status, 1, NULL);
    assert(GetFileAttributesA("test-profile.owner") != INVALID_FILE_ATTRIBUTES);
    check_viewer_rights(1);
    assert(!claimable(status));
    claim_as(status, 1, NULL); /* the owner may claim again */
    fp_ui_close();
    /* The owner is kept across restarts. */
    assert(!fp_ui_begin("test-profile", path, 1));
    check_viewer_rights(1);
    fp_ui_close();
    /* Another account owns it: this one stays a viewer. */
    FILE *f = fopen("test-profile.owner", "wb");
    assert(f && fputs("S-1-5-21-1000-2000-3000-1001", f) >= 0 && !fclose(f));
    assert(!fp_ui_begin("test-profile", path, 1));
    check_viewer_rights(0);
    assert(!claimable(status));
    claim_as(status, 0, "其他账户");
    check_viewer_rights(0);
    fp_ui_close();
    assert(DeleteFileA("test-profile.owner"));
}
static void once(const char *path, const char *op, int ok, int view) {
    SOCKET fd = command(path, op);
    check_reply(fd, ok, view);
    closesocket(fd);
}
int main(void) {
    char tmp[MAX_PATH], dir[MAX_PATH], path[108], status[108], lockfile[120];
    assert(GetTempPathA(MAX_PATH, tmp));
    assert(GetTempFileNameA(tmp, "fpt", 0, dir) && DeleteFileA(dir) && CreateDirectoryA(dir, NULL));
    assert(snprintf(path, sizeof(path), "%s\\control.sock", dir) < (int)sizeof(path));
    assert(snprintf(status, sizeof(status), "%s\\status.sock", dir) < (int)sizeof(status));
    snprintf(lockfile, sizeof(lockfile), "%s.lock", path);
    assert(!fp_ui_begin("test-profile", path, 1));
    assert(status_server != OP_INVALID_SOCKET && !strcmp(status_endpoint, status));
    check_viewer_rights(0);
    SOCKET watch = command(status, "watch");
    check_reply(watch, 1, 1);
    once(status, "status", 1, 1);
    once(status, "configure", 0, -1);
    once(status, "forward", 0, -1);
    once(status, "setMode", 0, -1);
    once(status, "connect", 0, -1);
    once(status, "disconnect", 0, -1);
    once(status, "unknown", 0, -1);
    assert(!writes && !fp_ui_wanted());
    once(path, "status", 1, 0);
    once(path, "connect", 1, -1);
    assert(writes == 1 && fp_ui_wanted());
    check_reply(watch, 1, 1);
    once(path, "disconnect", 1, -1);
    assert(writes == 2 && !fp_ui_wanted());
    check_reply(watch, 1, 1);
    closesocket(watch);
    fp_ui_close();
    assert(GetFileAttributesA(status) == INVALID_FILE_ATTRIBUTES);
    assert(!fp_ui_begin("test-profile", path, 0));
    assert(status_server == OP_INVALID_SOCKET && GetFileAttributesA(status) == INVALID_FILE_ATTRIBUTES);
    fp_ui_close();
    check_owner(path, status);
    assert(DeleteFileA(lockfile) && RemoveDirectoryA(dir));
    puts("PASS Windows viewer ACL, redaction, write isolation, watch, operator, private endpoint, owner claim");
    return 0;
}
