// Exercise the release boundary without an installed service or network.
#define FP_RELEASE_TAG "fastp2p-client-v2.0.204-cslee.9"
#include "github_update.c"
#include <assert.h>

#define NEW_TAG "fastp2p-client-v2.0.204-cslee.10"
#define HASH "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

static json_object *parse(const char *text) {
    json_object *j = op_json(text, strlen(text));
    assert(j);
    return j;
}

#ifndef _WIN32
static void check_user_helper(void) {
    char base[] = "/tmp/fp-helper-XXXXXX", parent[128], dir[160], own[192], cli[192], helper[4096];
    assert(mkdtemp(base));
    snprintf(parent,sizeof(parent),"%s/fastpeer",base);
    snprintf(dir,sizeof(dir),"%s/standalone",parent);
    snprintf(own,sizeof(own),"%s/fastp2p",dir);
    snprintf(cli,sizeof(cli),"%s/fastpeer",dir);
    assert(!mkdir(parent,0700) && !mkdir(dir,0700));
    assert(user_helper("/tmp/fastp2p",helper)==0);
    assert(!close(open(own,O_CREAT|O_EXCL|O_WRONLY,0700)));
    assert(user_helper(own,helper)<0);
    assert(!close(open(cli,O_CREAT|O_EXCL|O_WRONLY,0700)));
    assert(user_helper(own,helper)==1 && !strcmp(helper,cli));
    assert(!chmod(dir,0755) && user_helper(own,helper)<0);
    assert(!chmod(dir,0700) && !unlink(cli) && !symlink(own,cli));
    assert(user_helper(own,helper)<0);
    assert(!unlink(cli) && !unlink(own) && !rmdir(dir) && !rmdir(parent) && !rmdir(base));
}
#endif

static void check_policy(void) {
    assert(fp_github_newer(NEW_TAG, FP_RELEASE_TAG));
    assert(!fp_github_newer(FP_RELEASE_TAG, NEW_TAG));
    assert(!fp_github_newer(NEW_TAG, NEW_TAG));
    assert(!fp_github_newer(NEW_TAG "/evil", FP_RELEASE_TAG));
    assert(!fp_github_newer(NEW_TAG, "development"));
    assert(!fp_github_newer("fastp2p-client-v2.0.204-cslee.010", FP_RELEASE_TAG));
    /* FastPeer tags come after every old tag and order among themselves. */
    assert(fp_github_newer("fastpeer-v0.1.1", FP_RELEASE_TAG));
    assert(fp_github_newer("fastpeer-v0.1.1", "fastp2p-client-v9.9.999-cslee.99"));
    assert(!fp_github_newer(FP_RELEASE_TAG, "fastpeer-v0.1.1"));
    assert(fp_github_newer("fastpeer-v0.10.0", "fastpeer-v0.9.9"));
    assert(!fp_github_newer("fastpeer-v0.1.1", "fastpeer-v0.1.1"));
    assert(!fp_github_newer("fastpeer-v0.1.1", "fastpeer-v0.2.0"));
    assert(!fp_github_newer("fastpeer-v0.01.1", FP_RELEASE_TAG));
    assert(!fp_github_newer("fastpeer-v0.1", FP_RELEASE_TAG));
    assert(!fp_github_newer("fastpeer-v0.1.1-rc1", FP_RELEASE_TAG));
    assert(!fp_github_newer("fastpeer-0.1.1", FP_RELEASE_TAG));
    assert(!allowed_redirect("https://release-assets.githubusercontent.com.evil.org/path"));
    assert(!allowed_redirect("https://release-assets.githubusercontent.com@evil.org/path"));
    assert(!allowed_redirect("http://release-assets.githubusercontent.com/path"));
    assert(allowed_redirect("https://release-assets.githubusercontent.com/path?a=1"));
    json_object *j = parse("{\"source\":\"github\",\"tag\":\"" NEW_TAG "\",\"upgradeId\":1}");
    assert(fp_github_order(j, FP_RELEASE_TAG));
    json_object_object_add(j,"url",json_object_new_string("https://evil.invalid/bin"));
    assert(!fp_github_order(j, FP_RELEASE_TAG));
    json_object_object_del(j,"url");
    json_object_object_add(j,"sha256",json_object_new_string(HASH));
    assert(!fp_github_order(j, FP_RELEASE_TAG));
    json_object_put(j);
    j = parse("{\"source\":\"github\",\"tag\":\"" NEW_TAG "\\u0000x\",\"upgradeId\":2}");
    assert(!fp_github_order(j, FP_RELEASE_TAG));
    json_object_put(j);
}

static void check_metadata(void) {
    char body[1024];
    snprintf(body,sizeof(body),"{\"draft\":false,\"prerelease\":false,\"tag_name\":\"" NEW_TAG
        "\",\"assets\":[{\"name\":\"%s\",\"size\":3,\"state\":\"uploaded\",\"digest\":\"sha256:" HASH "\"}]}",
        fp_release_asset());
    json_object *j=parse(body);
    fp_github_job job={.tag=NEW_TAG};
    assert(metadata(&job,j));
    assert(job.size==3 && !strcmp(job.digest,HASH));
    job.size=0;
    json_object_object_add(j,"draft",json_object_new_boolean(1));
    assert(!metadata(&job,j));
    json_object_object_add(j,"draft",json_object_new_boolean(0));
    json_object_object_add(j,"prerelease",json_object_new_boolean(1));
    assert(!metadata(&job,j));
    json_object_object_add(j,"prerelease",json_object_new_boolean(0));
    json_object *asset=json_object_array_get_idx(op_get(j,"assets"),0);
    json_object_object_add(asset,"name",json_object_new_string("wrong-platform"));
    assert(!metadata(&job,j));
    json_object_object_add(asset,"name",json_object_new_string(fp_release_asset()));
    json_object_object_del(asset,"digest");
    assert(!metadata(&job,j));
    json_object_put(j);
    job.file=tmpfile();
    job.hash=EVP_MD_CTX_new();
    job.size=3;
    assert(job.file && job.hash);
    for(int bad=0;bad<=1;++bad) {
        job.used=0;
        assert(EVP_DigestInit_ex(job.hash,EVP_sha256(),NULL));
        assert(!receive("abcd",1,4,&job));
        assert(receive(bad?"abd":"abc",1,3,&job)==3);
        assert(verified(&job)==!bad);
    }
    EVP_MD_CTX_free(job.hash);
    fclose(job.file);
}

// Optional read-only transport smoke test. Fetch a text manifest, never run it.
static void check_public_api(void) {
    fp_github_job job={0};
    assert(curl_global_init(CURL_GLOBAL_DEFAULT)==CURLE_OK);
    job.metadata=malloc(FP_MAX_JSON);
    assert(job.metadata && fetch(&job,FP_API,0));
    json_object *o=op_json(job.metadata,job.used);
    unsigned fields[FP_TAG_FIELDS];
    const char *tag=string_field(o,"tag_name");
    assert(parse_tag(tag,fields));
    json_object *assets=op_get(o,"assets");
    for (size_t i=0;i<json_object_array_length(assets);++i) {
        json_object *a=json_object_array_get_idx(assets,i);
        if (strcmp(string_field(a,"name"),"SHA256SUMS.txt")) continue;
        job.size=op_integer(a,"size");
        const char *d=string_field(a,"digest");
        assert(job.size && job.size<65536 && strlen(d)==71 && !strncmp(d,"sha256:",7));
        memcpy(job.digest,d+7,65);
    }
    assert(job.size);
    job.used=0;
    job.file=tmpfile();
    job.hash=EVP_MD_CTX_new();
    assert(job.file && job.hash && EVP_DigestInit_ex(job.hash,EVP_sha256(),NULL));
    char url[320];
    snprintf(url,sizeof(url),FP_DOWNLOAD "%s/SHA256SUMS.txt",tag);
    assert(fetch(&job,url,1) && verified(&job));
    printf("Verified GitHub API and release CDN for %s\n",tag);
    EVP_MD_CTX_free(job.hash);
    fclose(job.file);
    free(job.metadata);
    json_object_put(o);
}

// The helper path re-execs this test binary. Simulate an interrupted transfer
// without opening a network connection or writing a core dump.
static void check_worker_isolation(void) {
    json_object *order = parse("{\"source\":\"github\",\"tag\":\"" NEW_TAG "\",\"upgradeId\":1}");
    fp_github_job *job = fp_github_start(order);
    assert(job);
    char staged[sizeof(job->staged)];
    strcpy(staged, job->staged);
    uint64_t id = 0;
    const char *failure = NULL;
    for (int i = 0; i < 500 && !fp_github_finish(&job, &id, &failure); ++i)
        usleep(10000);
    assert(!job && id == 1 && failure && !strcmp(failure, "download"));
    assert(access(staged, F_OK) != 0 && errno == ENOENT);
    job = fp_github_start(order);
    assert(job);
    strcpy(staged, job->staged);
    fp_github_cancel(&job);
    assert(!job && access(staged, F_OK) != 0 && errno == ENOENT);
    json_object_put(order);
}

// A supervisor owns the swap. None of these statuses may fall through
// to the C core-only installer, including a plain zero exit from an old UI.
static void check_bundle_result(void) {
    const char *reasons[] = {NULL, "metadata", "download", "verify", "apply", "busy", "apply"};
    for (int i = 0; i < 7; ++i) {
        fp_github_job *job = calloc(1, sizeof(*job));
        assert(job);
        job->bundle = 1;
        job->id = 55;
        job->child = fork();
        assert(job->child >= 0);
        if (!job->child) _exit(i == 6 ? 0 : 42+i);
        uint64_t id = 0;
        const char *failure = NULL;
        int result = 0;
        for (int j = 0; j < 500 && !result; ++j) {
            result = fp_github_finish(&job, &id, &failure);
            if (!result) usleep(10000);
        }
        assert(result == FP_GITHUB_SUPERVISED && !job && id == 55);
        assert(i ? failure && !strcmp(failure, reasons[i]) : !failure);
    }
}

int main(int argc,char **argv) {
    if (argc == 3 && !strcmp(argv[1], "--github-fetch")) {
        assert(!strcmp(argv[2], NEW_TAG));
        assert(write(STDOUT_FILENO, "partial", 7) == 7);
        raise(SIGKILL);
        return 1;
    }
    if (argc==2 && !strcmp(argv[1],"--live")) { check_public_api();return 0; }
    check_policy();
#ifndef _WIN32
    check_user_helper();
#endif
    check_bundle_result();
    check_metadata();
    if (*fp_release_asset()) {
        unsetenv("FASTP2P_DISABLE_GITHUB_UPDATE");
        check_worker_isolation();
    }
    return 0;
}
