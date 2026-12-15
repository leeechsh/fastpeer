#include "fp_enroll.h"
#include "wire.h"
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <string.h>

/* Only create on an authenticated gateway challenge. Never replace a damaged
 * or inaccessible binding. An administrator must explicitly rotate it. */
#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
static bool seed_file(const char *path, uint8_t seed[32]) {
    WCHAR name[4096];
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, name, 4096))
        return false;
    DWORD flags = FILE_FLAG_OPEN_REPARSE_POINT;
    HANDLE file = CreateFileW(name, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, flags, NULL);
    bool create = file == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND;
    DATA_BLOB in = {32, seed}, out = {0};
    DWORD n = 0;
    bool ok = false;
    if (create) {
        if (RAND_priv_bytes(seed, 32) != 1 ||
            !CryptProtectData(&in, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out))
            return false;
        file = CreateFileW(name, GENERIC_WRITE, 0, NULL, CREATE_NEW, flags, NULL);
        ok = file != INVALID_HANDLE_VALUE && WriteFile(file, out.pbData, out.cbData, &n, NULL) &&
             n == out.cbData && FlushFileBuffers(file);
    } else if (file != INVALID_HANDLE_VALUE) {
        BY_HANDLE_FILE_INFORMATION info;
        BYTE blob[4096];
        in.pbData = blob;
        if (GetFileInformationByHandle(file, &info) &&
            !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && info.nNumberOfLinks == 1 &&
            ReadFile(file, blob, sizeof(blob), &in.cbData, NULL) && in.cbData < sizeof(blob) &&
            CryptUnprotectData(&in, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out) &&
            out.cbData == 32) {
            memcpy(seed, out.pbData, 32);
            ok = true;
        }
    }
    if (file != INVALID_HANDLE_VALUE)
        CloseHandle(file);
    if (out.pbData) {
        OPENSSL_cleanse(out.pbData, out.cbData);
        LocalFree(out.pbData);
    }
    return ok;
}
#else
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
static bool seed_file(const char *path, uint8_t seed[32]) {
    int flags = O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;
    int fd = open(path, O_RDONLY | flags);
    bool create = fd < 0 && errno == ENOENT;
    if (create)
        fd = open(path, O_WRONLY | flags | O_CREAT | O_EXCL, 0600);
    if (fd < 0)
        return false;
    struct stat st;
    uint8_t record[36] = "FPI2";
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
              !(st.st_mode & 077) && st.st_nlink == 1;
    if (ok && create)
        ok = RAND_priv_bytes(record + 4, 32) == 1 &&
             write(fd, record, sizeof(record)) == sizeof(record) && fsync(fd) == 0;
    else if (ok)
        ok = st.st_size == sizeof(record) && read(fd, record, sizeof(record)) == sizeof(record) &&
             !memcmp(record, "FPI2", 4);
    if (ok)
        memcpy(seed, record + 4, 32);
    OPENSSL_cleanse(record, sizeof(record));
    return close(fd) == 0 && ok;
}
#endif

EVP_PKEY *fp_enroll_open(const char *path) {
    uint8_t seed[32];
    EVP_PKEY *key = NULL;
    if (path && *path && seed_file(path, seed))
        key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, sizeof(seed));
    OPENSSL_cleanse(seed, sizeof(seed));
    return key;
}

bool fp_enroll_sign(EVP_PKEY *key, const uint8_t *msg, size_t size, uint8_t sig[64]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    size_t n = 64;
    bool ok = ctx && key && EVP_DigestSignInit(ctx, NULL, NULL, NULL, key) == 1 &&
              EVP_DigestSign(ctx, sig, &n, msg, size) == 1 && n == 64;
    EVP_MD_CTX_free(ctx);
    return ok;
}

bool fp_enroll_claim(EVP_PKEY *key, const uint8_t nonce[32], uint64_t node,
                     uint8_t proof[FP_CLAIM_SIZE]) {
    static const char context[] = "FastPeer enrollment v2";
    uint8_t msg[sizeof(context) + 40];
    memcpy(msg, context, sizeof(context));
    memcpy(msg + sizeof(context), nonce, 32);
    op_put64(msg + sizeof(context) + 32, node);
    size_t n = 32;
    return key && EVP_PKEY_get_raw_public_key(key, proof, &n) == 1 && n == 32 &&
           fp_enroll_sign(key, msg, sizeof(msg), proof + 32);
}

/* The control channel authenticates the issuer. The site verifies its signature. */
bool fp_ticket_matches(EVP_PKEY *key, const uint8_t *b, size_t size, const char *node,
                       const char *url) {
    uint8_t pub[32], digest[32];
    size_t n = sizeof(pub);
    return key && b && node && url && size >= 143 && size <= FP_TICKET_MAX &&
           !memcmp(b, "FPT2", 4) && b[76] && b[78] <= 32 &&
           size == 143u + b[76] + b[77] + 8u * b[78] &&
           strlen(node) == b[77] && !memcmp(b + 79 + b[76], node, b[77]) &&
           EVP_PKEY_get_raw_public_key(key, pub, &n) == 1 && n == 32 && !memcmp(pub, b + 12, n) &&
           SHA256((const uint8_t *)url, strlen(url), digest) && !memcmp(digest, b + 44, 32);
}
