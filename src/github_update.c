// The control server can request a check, never select the origin, executable
// path, digest, redirect target or arguments. Only the CLI links this module.
#include "github_update.h"
#include "update.h"
#include "wire.h"
#include <openssl/evp.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#include <process.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/stat.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#include <unistd.h>
#endif

#define FP_REPOSITORY "leeechsh/fastpeer"
#define FP_API "https://api.github.com/repos/" FP_REPOSITORY "/releases/latest"
#define FP_DOWNLOAD "https://github.com/" FP_REPOSITORY "/releases/download/"
#define FP_MAX_JSON OP_FRAME_LIMIT
#define FP_MAX_BINARY (128u << 20)
#ifndef FP_RELEASE_TAG
#define FP_RELEASE_TAG ""
#endif

const char *fp_release_tag(void) { return FP_RELEASE_TAG; }
const char *fp_release_asset(void) {
#if defined(_WIN32) && defined(__x86_64__)
    return "fastp2p-windows-x86_64.exe";
#elif defined(__APPLE__) && defined(__aarch64__)
    return "fastp2p-macos-arm64";
#elif defined(__APPLE__) && defined(__x86_64__)
    return "fastp2p-macos-x86_64";
#elif defined(__linux__) && !defined(__ANDROID__) && defined(__x86_64__)
    return "fastp2p-linux-static-x86_64";
#elif defined(__linux__) && !defined(__ANDROID__) && defined(__aarch64__)
    return "fastp2p-linux-static-aarch64";
#elif defined(__linux__) && defined(__arm__) && __ARM_ARCH == 7 && defined(__ARM_PCS_VFP)
    return "fastp2p-linux-static-armv7";
#elif defined(__linux__) && defined(__riscv) && __riscv_xlen == 64
    return "fastp2p-linux-static-riscv64";
#elif defined(__linux__) && (defined(__mips64) || defined(__mips64__)) && defined(__MIPSEL__)
    return "fastp2p-linux-static-mips64el";
#else
    return "";
#endif
}

/* Two tag formats order releases. The old one, fastp2p-client-vA.B.C-cslee.N,
 * names the upstream version and our release number. FastPeer releases are
 * fastpeer-vX.Y.Z and come after every old one. fields[0] is the format. */
#define FP_TAG_FIELDS 5
static int parse_numbers(const char *p, const char *const *before, int count, unsigned *fields) {
    for (int i = 0; i < count; ++i) {
        size_t n = strlen(before[i]);
        if (strncmp(p, before[i], n)) return 0;
        p += n;
        n = strspn(p, "0123456789");
        if (!n || n > 9 || (*p == '0' && (n > 1 || i == 3))) return 0;
        fields[i] = (unsigned)strtoul(p, NULL, 10);
        p += n;
    }
    return !*p;
}

static int parse_tag(const char *p, unsigned fields[FP_TAG_FIELDS]) {
    static const char *const old[] = {"fastp2p-client-v", ".", ".", "-cslee."};
    static const char *const peer[] = {"fastpeer-v", ".", "."};
    if (!p) return 0;
    memset(fields, 0, FP_TAG_FIELDS * sizeof *fields);
    if (parse_numbers(p, old, 4, fields + 1)) return 1;
    fields[0] = 1;
    return parse_numbers(p, peer, 3, fields + 1);
}

int fp_github_newer(const char *target, const char *current) {
    unsigned a[FP_TAG_FIELDS], b[FP_TAG_FIELDS];
    if (!parse_tag(target, a) || !parse_tag(current, b)) return 0;
    for (int i = 0; i < FP_TAG_FIELDS; ++i)
        if (a[i] != b[i]) return a[i] > b[i];
    return 0;
}

int fp_github_enabled(void) {
    unsigned version[FP_TAG_FIELDS];
    const char *disabled = getenv("FASTP2P_DISABLE_GITHUB_UPDATE");
    return (!disabled || strcmp(disabled, "1")) && *fp_release_asset() &&
           parse_tag(fp_release_tag(), version) && fp_update_managed();
}

static const char *string_field(json_object *o, const char *name) {
    json_object *s = op_get(o, name);
    if (!json_object_is_type(s, json_type_string)) return "";
    const char *text = json_object_get_string(s);
    return text && strlen(text) == (size_t)json_object_get_string_len(s) ? text : "";
}

int fp_github_order(json_object *order, const char *current) {
    return json_object_is_type(order, json_type_object) && json_object_object_length(order) == 3 &&
           !strcmp(string_field(order, "source"), "github") &&
           json_object_is_type(op_get(order, "upgradeId"), json_type_int) &&
           op_integer(order, "upgradeId") > 0 && op_integer(order, "upgradeId") < (UINT64_C(1) << 53) &&
           fp_github_newer(string_field(order, "tag"), current);
}

struct fp_github_job {
    uint64_t id;
    char tag[96], staged[4200], digest[65];
    size_t size, used;
    const char *failure;
    int bundle;
    char *metadata;
    FILE *file;
    EVP_MD_CTX *hash;
    atomic_int done, cancel;
#ifdef _WIN32
    HANDLE thread;
#else
    pid_t child;
#endif
};

static int metadata(fp_github_job *job, json_object *o) {
    if (!json_object_is_type(o,json_type_object)) return 0;
    json_object *assets = op_get(o, "assets");
    if (strcmp(string_field(o, "tag_name"), job->tag) ||
        !json_object_is_type(op_get(o, "draft"), json_type_boolean) ||
        !json_object_is_type(op_get(o, "prerelease"), json_type_boolean) ||
        json_object_get_boolean(op_get(o, "draft")) || json_object_get_boolean(op_get(o, "prerelease")) ||
        !json_object_is_type(assets, json_type_array)) return 0;
    for (size_t i = 0; i < json_object_array_length(assets); ++i) {
        json_object *a = json_object_array_get_idx(assets, i);
        if (!json_object_is_type(a, json_type_object) || strcmp(string_field(a,"name"),fp_release_asset())) continue;
        const char *digest = string_field(a,"digest");
        uint64_t size = op_integer(a,"size");
        if (job->size || strcmp(string_field(a,"state"),"uploaded") ||
            !json_object_is_type(op_get(a,"size"),json_type_int) || !size || size > FP_MAX_BINARY ||
            strncmp(digest,"sha256:",7) || strlen(digest+7)!=64 || strspn(digest+7,"0123456789abcdef")!=64)
            return 0;
        memcpy(job->digest,digest+7,65);
        job->size=(size_t)size;
    }
    return job->size != 0;
}

static size_t receive(char *data, size_t size, size_t count, void *opaque) {
    fp_github_job *job = opaque;
    if (size && count > SIZE_MAX/size) return 0;
    size_t n = size*count;
    if (atomic_load(&job->cancel)) return 0;
    if (job->file) {
        if (job->used > job->size || n > job->size-job->used || fwrite(data,1,n,job->file)!=n ||
            EVP_DigestUpdate(job->hash,data,n)!=1) return 0;
    } else {
        if (job->used > FP_MAX_JSON || n > FP_MAX_JSON-job->used) return 0;
        memcpy(job->metadata+job->used,data,n);
    }
    job->used+=n;
    return n;
}

static int progress(void *opaque, curl_off_t a, curl_off_t b, curl_off_t c, curl_off_t d) {
    (void)a; (void)b; (void)c; (void)d;
    return atomic_load(&((fp_github_job *)opaque)->cancel);
}

static int allowed_redirect(const char *url) {
    static const char prefix[] = "https://release-assets.githubusercontent.com/";
    return url && !strncmp(url,prefix,sizeof(prefix)-1);
}

// Use a fresh TLS context with public roots, never the private WSS CA, custom
// DNS entries, login headers or proxy credentials. Check the redirect BEFORE
// connecting. GitHub's signed CDN query is never logged.
static int fetch(fp_github_job *job, const char *url, int asset) {
    CURL *h = curl_easy_init();
    int ok = 0;
    if (!h) return 0;
#define SET(k,v) do { if (curl_easy_setopt(h,k,v)!=CURLE_OK) goto out; } while(0)
    SET(CURLOPT_PROTOCOLS_STR,"https");
    SET(CURLOPT_FOLLOWLOCATION,0L);
    SET(CURLOPT_SSL_VERIFYHOST,2L);
    SET(CURLOPT_SSL_VERIFYPEER,1L);
    SET(CURLOPT_SSLVERSION,(long)CURL_SSLVERSION_TLSv1_2);
#if defined(__linux__)
    const char *paths[]={"/etc/ssl/certs/ca-certificates.crt","/etc/pki/tls/certs/ca-bundle.crt","/etc/ssl/cert.pem","/etc/ssl/certs/ca-bundle.crt",NULL};
    for (int i=0;paths[i];++i) if (!access(paths[i],R_OK)) { SET(CURLOPT_CAINFO,paths[i]); break; }
#endif
    SET(CURLOPT_PROXY,"");
    SET(CURLOPT_USERAGENT,"fastp2p-release-client");
    SET(CURLOPT_NOSIGNAL,1L);
    SET(CURLOPT_CONNECTTIMEOUT,15L);
    SET(CURLOPT_TIMEOUT,asset ? 240L : 20L);
    SET(CURLOPT_XFERINFOFUNCTION,progress);
    SET(CURLOPT_XFERINFODATA,job);
    SET(CURLOPT_NOPROGRESS,0L);
    SET(CURLOPT_WRITEFUNCTION,receive);
    SET(CURLOPT_WRITEDATA,job);
    SET(CURLOPT_URL,url);
    for (int i=0;i<2;++i) {
        long status=0;
        CURLcode result = curl_easy_perform(h);
        if (result != CURLE_OK || curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &status) != CURLE_OK) {
            fprintf(stderr, "fastp2p: release %s transfer failed (curl %d)\n",
                    asset ? "asset" : "metadata", (int)result);
            break;
        }
        if (status==200) {ok=1;break;}
        char *next=NULL;
        if (!asset || i || (status!=302 && status!=307) ||
            curl_easy_getinfo(h,CURLINFO_REDIRECT_URL,&next)!=CURLE_OK || !allowed_redirect(next)) {
            fprintf(stderr, "fastp2p: release %s rejected (HTTP %ld)\n", asset ? "asset" : "metadata", status);
            break;
        }
        SET(CURLOPT_URL,next);
        // Discard any HTML in the 302 body.
        if (fflush(job->file) || fseek(job->file,0,SEEK_SET) || EVP_DigestInit_ex(job->hash,EVP_sha256(),NULL)!=1) break;
        job->used=0;
    }
out:
    curl_easy_cleanup(h);
    return ok;
#undef SET
}

static int verified(fp_github_job *job) {
    unsigned char raw[EVP_MAX_MD_SIZE];
    unsigned n=0;
    char hex[65];
    if (job->used!=job->size || EVP_DigestFinal_ex(job->hash,raw,&n)!=1 || n!=32) return 0;
    for (unsigned i=0;i<n;++i) snprintf(hex+2*i,3,"%02x",raw[i]);
    return !strcmp(hex,job->digest);
}

static const char *download(fp_github_job *job) {
    job->metadata=malloc(FP_MAX_JSON);
    if (!job->metadata || !fetch(job,FP_API,0)) return "metadata";
    json_object *o=op_json(job->metadata,job->used);
    int valid=o && metadata(job,o);
    if (!valid) {
        if (o && json_object_is_type(o, json_type_object) && strcmp(string_field(o, "tag_name"), job->tag))
            fputs("fastp2p: GitHub Latest differs from requested tag\n", stderr);
        else
            fputs("fastp2p: release metadata or platform asset is invalid\n", stderr);
    }
    if (o) json_object_put(o);
    if (!valid) return "metadata";
    job->used=0;
#ifdef _WIN32
    if (fp_update_stage_path(job->staged,sizeof(job->staged))) return "apply";
    job->file=fp_update_create(job->staged);
#else
    job->file=stdout; // The parent created the private file, never a path supplied by the gateway.
#endif
    job->hash=EVP_MD_CTX_new();
    if (!job->file || !job->hash || EVP_DigestInit_ex(job->hash,EVP_sha256(),NULL)!=1) return "apply";
    char url[320];
    snprintf(url,sizeof(url),FP_DOWNLOAD "%s/%s",job->tag,fp_release_asset());
    int ok=fetch(job,url,1);
    int failed=fclose(job->file);
    job->file=NULL;
    if (failed || !ok) return "download";
    return verified(job) ? NULL : "verify";
}

static void run_download(fp_github_job *job) {
    job->failure=download(job);
    if (job->file) fclose(job->file);
    EVP_MD_CTX_free(job->hash);
    free(job->metadata);
}

#ifdef _WIN32
static unsigned __stdcall worker(void *arg) {
    fp_github_job *job = arg;
    run_download(job);
    atomic_store(&job->done, 1);
    return 0;
}
#else
// A fresh process keeps libcurl, OpenSSL and JSON parsing off the tunnel
// process's heap and the small default pthread stack on static musl builds.
// Only a dedicated exit code after a successful close AND digest check commits.
enum { FETCH_VERIFIED = 42, FETCH_METADATA, FETCH_DOWNLOAD, FETCH_VERIFY, FETCH_APPLY };

int fp_github_fetch_child(const char *tag) {
    if (!strncmp(fp_release_tag(), "fastpeer-v", 10) || !fp_github_enabled() ||
        !fp_github_newer(tag, fp_release_tag()) ||
        curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) return FETCH_METADATA;
    fp_github_job job = {0};
    snprintf(job.tag, sizeof(job.tag), "%s", tag);
    run_download(&job);
    curl_global_cleanup();
    if (!job.failure) return FETCH_VERIFIED;
    if (!strcmp(job.failure, "metadata")) return FETCH_METADATA;
    if (!strcmp(job.failure, "verify")) return FETCH_VERIFY;
    if (!strcmp(job.failure, "apply")) return FETCH_APPLY;
    return FETCH_DOWNLOAD;
}

static int start_child(fp_github_job *job) {
    char own[4096];
    if (fp_update_own_path(own, sizeof(own)) ||
        fp_update_stage_path(job->staged, sizeof(job->staged))) return -1;
    int fd = open(job->staged, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    long limit = sysconf(_SC_OPEN_MAX);
    job->child = fork();
    if (!job->child) {
        if (dup2(fd, STDOUT_FILENO) < 0) _exit(127);
        // Do not let the helper keep control sockets, tunnels or locks alive.
#ifdef SYS_close_range
        if (syscall(SYS_close_range, 3u, ~0u, 0u) != 0)
#endif
        {
            if (limit < 0) _exit(127);
            for (long i = 3; i < limit; ++i) close((int)i);
        }
        char *const args[] = {own, "--github-fetch", job->tag, NULL};
        execv(own, args);
        _exit(127);
    }
    close(fd);
    return job->child < 0 ? -1 : 0;
}

static int child_done(fp_github_job *job, int cancel) {
    int status;
    if (cancel) kill(job->child, SIGKILL);
    pid_t result;
    do {
        result = waitpid(job->child, &status, cancel ? 0 : WNOHANG);
    } while (result < 0 && errno == EINTR);
    if (!result) return 0;
    job->failure = "download";
    if (result > 0 && WIFEXITED(status)) {
        switch (WEXITSTATUS(status)) {
        case FETCH_VERIFIED: job->failure = NULL; break;
        case FETCH_METADATA: job->failure = "metadata"; break;
        case FETCH_VERIFY: job->failure = "verify"; break;
        case FETCH_APPLY: job->failure = "apply"; break;
        }
    } else if (result > 0 && WIFSIGNALED(status) && !cancel) {
        fprintf(stderr, "fastp2p: release download helper terminated by signal %d\n", WTERMSIG(status));
    }
    return 1;
}
#endif

/* Full installations provision a protected copy of FastPeer next to the
 * service. Never look in PATH, the current directory or the user's desktop.
 * Return 0 only for a standalone CLI. A broken helper must fail closed. */
#ifndef _WIN32
/* Only the supervised user layout can invoke its adjacent CLI. Do not
 * derive executable paths from gateway fields, HOME or the control socket. */
static int user_helper(const char *own, char helper[4096]) {
    const char suffix[] = "/fastpeer/standalone/fastp2p";
    size_t n = strlen(own);
    if (n < sizeof(suffix) || strcmp(own + n - sizeof(suffix) + 1, suffix))
        return 0;
    uid_t uid = geteuid();
    struct stat st;
    if (uid != getuid() || n >= 4095 || lstat(own, &st) || !S_ISREG(st.st_mode) ||
        st.st_uid != uid || (st.st_mode & 0022))
        return -1;
    size_t dir = n - strlen("/fastp2p");
    memcpy(helper, own, dir);
    helper[dir] = 0;
    if (lstat(helper, &st) || !S_ISDIR(st.st_mode) || st.st_uid != uid || (st.st_mode & 0077))
        return -1;
    strcpy(helper + dir, "/fastpeer");
    if (lstat(helper, &st) || !S_ISREG(st.st_mode) || st.st_uid != uid || (st.st_mode & 0022))
        return -1;
    return 1;
}
#endif

static int start_bundle(fp_github_job *job) {
    if (strncmp(job->tag, "fastpeer-v", 10)) return 0;
#ifdef _WIN32
    wchar_t path[4096], cmd[4300];
    DWORD n = GetModuleFileNameW(NULL, path, 4096);
    if (!n || n >= 4096) return -1;
    wchar_t *file = wcsrchr(path, L'\\');
    if (!file || file-path > 4050) return -1;
    wcscpy(file+1, L"fastpeer-update.exe");
    DWORD attr = GetFileAttributesW(path);
    if (attr == INVALID_FILE_ATTRIBUTES) return GetLastError()==ERROR_FILE_NOT_FOUND ? 0 : -1;
    if ((attr & (FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)) ||
        swprintf(cmd,4300,L"\"%ls\" --gateway-update %hs",path,job->tag)<=0) return -1;
    STARTUPINFOW si = {0}; PROCESS_INFORMATION pi = {0};
    si.cb = sizeof(si);
    if (!CreateProcessW(path,cmd,NULL,NULL,FALSE,CREATE_NO_WINDOW,NULL,NULL,&si,&pi)) return -1;
    CloseHandle(pi.hThread);
    job->thread=pi.hProcess;
#else
    char own[4096];
    if (fp_update_own_path(own,sizeof(own))) return -1;
    char adjacent[4096];
    const char *helper="/usr/local/fastpeer/fastpeer-update";
    char *operation="--gateway-update";
    if (strcmp(own,"/usr/local/fastpeer/fastp2p")) {
        const char *managed = getenv("FASTPEER_USER_MANAGED");
        if (!managed || strcmp(managed,"1")) return 0;
        int found = user_helper(own, adjacent);
        if (found <= 0) return found;
        helper = adjacent;
        operation = "--user-gateway-update";
    } else {
        struct stat st;
        if (lstat(helper,&st)) return errno==ENOENT ? 0 : -1;
        if (!S_ISREG(st.st_mode) || st.st_uid || (st.st_mode & 0022) ||
            lstat("/usr/local/fastpeer",&st) || !S_ISDIR(st.st_mode) || st.st_uid ||
            (st.st_mode & 0022) || geteuid()) return -1;
    }
    long limit=sysconf(_SC_OPEN_MAX);
    job->child=fork();
    if (job->child<0) return -1;
    if (!job->child) {
#ifdef SYS_close_range
        if (syscall(SYS_close_range,3u,~0u,0u)!=0)
#endif
        {
            if (limit<0) _exit(46);
            for (long fd=3;fd<limit;++fd) close((int)fd);
        }
        char *const args[]={(char *)helper,operation,job->tag,NULL};
        execv(helper,args);
        _exit(46);
    }
#endif
    job->bundle=1;
    return 1;
}

/* Shared exit protocol with ui/internal/updater. Success means the independent
 * supervisor owns restart and rollback; do not terminate the service here. */
static int bundle_done(fp_github_job *job,int cancel) {
    unsigned code=46;
#ifdef _WIN32
    DWORD result;
    if (WaitForSingleObject(job->thread,0)==WAIT_TIMEOUT) {
        if (!cancel) return 0;
        TerminateProcess(job->thread,46);
    }
    if (GetExitCodeProcess(job->thread,&result)) code=result;
    CloseHandle(job->thread);
#else
    int status;
    if (cancel) kill(job->child,SIGKILL);
    pid_t pid;
    do { pid=waitpid(job->child,&status,cancel ? 0 : WNOHANG); } while(pid<0 && errno==EINTR);
    if (!pid) return 0;
    if (pid>0 && WIFEXITED(status)) code=(unsigned)WEXITSTATUS(status);
#endif
    switch(code) {
    case 42: job->failure=NULL; break;
    case 43: job->failure="metadata"; break;
    case 44: job->failure="download"; break;
    case 45: job->failure="verify"; break;
    case 47: job->failure="busy"; break;
    default: job->failure="apply"; break;
    }
    return 1;
}

fp_github_job *fp_github_start(json_object *order) {
    if (!fp_github_enabled() || !fp_github_order(order,fp_release_tag())) return NULL;
    fp_github_job *job=calloc(1,sizeof(*job));
    if (!job) return NULL;
    atomic_init(&job->done,0);
    atomic_init(&job->cancel,0);
    job->id=op_integer(order,"upgradeId");
    strcpy(job->tag,string_field(order,"tag"));
    int bundle=start_bundle(job);
    /* FastPeer installations require the signed package updater. A missing
     * helper must never downgrade the order to the legacy core-only path. */
    if (bundle<0 || (!bundle && !strncmp(fp_release_tag(),"fastpeer-v",10))) { free(job); return NULL; }
    if (bundle) return job;
#ifdef _WIN32
    job->thread=(HANDLE)_beginthreadex(NULL,0,worker,job,0,NULL);
    if (!job->thread) { free(job); return NULL; }
#else
    if (start_child(job)) {
        fp_update_discard(job->staged);
        free(job);
        return NULL;
    }
#endif
    return job;
}

static int worker_done(fp_github_job *job, int cancel) {
    if (job->bundle) return bundle_done(job,cancel);
#ifdef _WIN32
    if (cancel) atomic_store(&job->cancel, 1);
    else if (!atomic_load(&job->done)) return 0;
    WaitForSingleObject(job->thread,INFINITE);
    CloseHandle(job->thread);
    return 1;
#else
    return child_done(job, cancel);
#endif
}

int fp_github_finish(fp_github_job **slot, uint64_t *id, const char **failure) {
    fp_github_job *job=*slot;
    if (!job || !worker_done(job, 0)) return 0;
    *id=job->id;
    *failure=job->failure;
    if (job->bundle) { free(job); *slot=NULL; return FP_GITHUB_SUPERVISED; }
    char error[256] = {0};
    if (!*failure && fp_update_apply(job->staged,job->tag,error,sizeof(error))) {
        fprintf(stderr, "fastp2p: release installation failed: %s\n", error);
        *failure = "apply";
    }
    if (*failure) fp_update_discard(job->staged);
    free(job);
    *slot=NULL;
    return 1;
}

void fp_github_cancel(fp_github_job **slot) {
    fp_github_job *job=*slot;
    if (!job) return;
    worker_done(job, 1);
    fp_update_discard(job->staged);
    free(job);
    *slot=NULL;
}
