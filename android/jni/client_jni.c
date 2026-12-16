#include "fastp2p.h"
#include "../../src/rule_update.h"
#include "bootstrap.h"
#include <jni.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    JavaVM *vm;
    jobject listener;
    jmethodID callback;
    jmethodID config_callback;
    fastp2p_client *client;
    fp_rule_update *rule_update;
    int receiving_config;
    int callback_failed;
    int restart_requested, mobile_vpn;
} binding;

enum { STEP_RESTART_REQUESTED = 1 };

static int bind_config(JNIEnv *env, binding *b);

static void request_restart(void *user) {
    binding *b = user;
    b->restart_requested = 1;
}

static int receive_config(const char *fields, uint64_t revision, void *user) {
    binding *b = user;
    JNIEnv *env = NULL;
    size_t size = strlen(fields);
    if (size > 65536 || (*b->vm)->GetEnv(b->vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK)
        return FASTP2P_EINVAL;
    jbyteArray json = (*env)->NewByteArray(env, (jsize)size);
    if (json)
        (*env)->SetByteArrayRegion(env, json, 0, (jsize)size, (const jbyte *)fields);
    int result = FASTP2P_EIO;
    if (json && !(*env)->ExceptionCheck(env)) {
        b->receiving_config = 1;
        result = (*env)->CallIntMethod(env, b->listener, b->config_callback,
                                      (jlong)(intptr_t)b, json, (jlong)revision);
        b->receiving_config = 0;
    }
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        result = FASTP2P_EIO;
    }
    if (b->rule_update) {
        if (result == FASTP2P_OK)
            fp_client_rules_commit(b->rule_update);
        else
            fp_client_rules_abort(b->rule_update);
        b->rule_update = NULL;
    }
    if (json)
        (*env)->DeleteLocalRef(env, json);
    return result;
}

static jstring utf8_to_jstring(JNIEnv *env, const char *s) {
    if (!s)
        s = "";
    size_t len = strlen(s);
    if (len > (size_t)INT32_MAX / 2)
        return NULL;
    jchar *buf = malloc((len + 1) * sizeof(*buf));
    if (!buf)
        return NULL;
    const unsigned char *p = (const unsigned char *)s;
    const unsigned char *end = p + len;
    jsize out = 0;
    while (p < end) {
        uint32_t cp = 0xFFFD;
        unsigned char c0 = *p++;
        if (c0 < 0x80) {
            cp = c0;
        } else if ((c0 & 0xE0) == 0xC0 && p < end && (p[0] & 0xC0) == 0x80) {
            uint32_t v = ((uint32_t)(c0 & 0x1F) << 6) | (uint32_t)(p[0] & 0x3F);
            if (v >= 0x80) {
                cp = v;
                ++p;
            }
        } else if ((c0 & 0xF0) == 0xE0 && end - p >= 2 &&
                   (p[0] & 0xC0) == 0x80 && (p[1] & 0xC0) == 0x80) {
            uint32_t v = ((uint32_t)(c0 & 0x0F) << 12) |
                         ((uint32_t)(p[0] & 0x3F) << 6) | (uint32_t)(p[1] & 0x3F);
            if (v >= 0x800 && (v < 0xD800 || v > 0xDFFF)) {
                cp = v;
                p += 2;
            }
        } else if ((c0 & 0xF8) == 0xF0 && end - p >= 3 &&
                   (p[0] & 0xC0) == 0x80 && (p[1] & 0xC0) == 0x80 && (p[2] & 0xC0) == 0x80) {
            uint32_t v = ((uint32_t)(c0 & 0x07) << 18) |
                         ((uint32_t)(p[0] & 0x3F) << 12) |
                         ((uint32_t)(p[1] & 0x3F) << 6) | (uint32_t)(p[2] & 0x3F);
            if (v >= 0x10000 && v <= 0x10FFFF) {
                cp = v;
                p += 3;
            }
        }
        if (cp <= 0xFFFF) {
            buf[out++] = (jchar)cp;
        } else {
            cp -= 0x10000;
            buf[out++] = (jchar)(0xD800 + (cp >> 10));
            buf[out++] = (jchar)(0xDC00 + (cp & 0x3FF));
        }
    }
    jstring result = (*env)->NewString(env, buf, out);
    free(buf);
    return result;
}

static void notify(fastp2p_client *client, const fastp2p_event *event, void *user) {
    (void)client;
    binding *b = user;
    JNIEnv *env = NULL;
    if ((*b->vm)->GetEnv(b->vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) {
        b->callback_failed = 1;
        return;
    }
    if ((*env)->ExceptionCheck(env)) {
        b->callback_failed = 1;
        return;
    }
    char id[32];
    snprintf(id, sizeof(id), "%" PRIu64, event->id);
    jstring jid = utf8_to_jstring(env, id);
    jstring message = jid && !(*env)->ExceptionCheck(env)
                          ? utf8_to_jstring(env, event->message ? event->message : "")
                          : NULL;
    if (jid && message && !(*env)->ExceptionCheck(env)) {
        (*env)->CallVoidMethod(env, b->listener, b->callback, (jint)event->type, (jint)event->state,
                               (jint)event->code, jid, message);
    } else {
        b->callback_failed = 1;
    }
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        b->callback_failed = 1;
    }
    if (jid)
        (*env)->DeleteLocalRef(env, jid);
    if (message)
        (*env)->DeleteLocalRef(env, message);
}

JNIEXPORT jlong JNICALL Java_top_fastp2p_cclient_NativeClient_create(JNIEnv *env, jclass type,
                                                                        jbyteArray json,
                                                                        jstring token, jstring ca,
                                                                        jobject listener) {
    (void)type;
    if (!json || !token || !listener)
        return 0;
    jsize length = (*env)->GetArrayLength(env, json);
    if (length <= 0 || length > 1024 * 1024)
        return 0;
    binding *b = calloc(1, sizeof(*b));
    char *text = malloc((size_t)length + 1);
    if (!b || !text) {
        free(b);
        free(text);
        return 0;
    }
    (*env)->GetByteArrayRegion(env, json, 0, length, (jbyte *)text);
    text[length] = 0;
    if ((*env)->ExceptionCheck(env) || memchr(text, 0, (size_t)length)) {
        free(text);
        free(b);
        return 0;
    }
    if ((*env)->GetJavaVM(env, &b->vm) != JNI_OK) {
        free(text);
        free(b);
        return 0;
    }
    b->listener = (*env)->NewGlobalRef(env, listener);
    jclass cls = b->listener ? (*env)->GetObjectClass(env, listener) : NULL;
    if (cls) {
        b->callback = (*env)->GetMethodID(env, cls, "onNativeEvent",
                                          "(IIILjava/lang/String;Ljava/lang/String;)V");
        (*env)->DeleteLocalRef(env, cls);
    }
    if (!b->listener || !b->callback || (*env)->ExceptionCheck(env)) {
        if ((*env)->ExceptionCheck(env))
            (*env)->ExceptionClear(env);
        if (b->listener)
            (*env)->DeleteGlobalRef(env, b->listener);
        free(text);
        free(b);
        return 0;
    }
    const char *secret = (*env)->GetStringUTFChars(env, token, NULL);
    const char *certificate = ca && secret ? (*env)->GetStringUTFChars(env, ca, NULL) : NULL;
    int result = FASTP2P_EINVAL;
    if (secret && (!ca || certificate) && !(*env)->ExceptionCheck(env))
        result = fastp2p_client_create_json(text, secret, certificate, notify, b, &b->client);
    if ((*env)->ExceptionCheck(env))
        (*env)->ExceptionClear(env);
    if (secret)
        (*env)->ReleaseStringUTFChars(env, token, secret);
    if (certificate)
        (*env)->ReleaseStringUTFChars(env, ca, certificate);
    free(text);
    if (result) {
        if (b->listener)
            (*env)->DeleteGlobalRef(env, b->listener);
        free(b);
        return 0;
    }
    fastp2p_client_set_restart_handler(b->client, request_restart, b);
    (void)bind_config(env, b);
    return (jlong)(intptr_t)b;
}

JNIEXPORT void JNICALL Java_top_fastp2p_cclient_NativeClient_setUnderlayNetwork(
        JNIEnv *env, jclass cls, jint family, jlong network, jint index) {
    (void)env; (void)cls;
    fastp2p_android_set_underlay_network(family, (uint64_t)network, index > 0 ? (unsigned)index : 0);
}

JNIEXPORT jint JNICALL Java_top_fastp2p_cclient_NativeClient_setEnrollmentSeed(
        JNIEnv *env, jclass cls, jlong handle, jbyteArray seed) {
    (void)cls;
    binding *b = (binding *)(intptr_t)handle;
    if (!b || !seed || (*env)->GetArrayLength(env, seed) != 32)
        return FASTP2P_EINVAL;
    uint8_t key[32] = {0};
    (*env)->GetByteArrayRegion(env, seed, 0, 32, (jbyte *)key);
    int result = (*env)->ExceptionCheck(env) ? FASTP2P_EIO :
                 fastp2p_client_set_enrollment_seed(b->client, key, sizeof(key));
    for (size_t i = 0; i < sizeof(key); ++i)
        ((volatile uint8_t *)key)[i] = 0;
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_top_fastp2p_cclient_NativeClient_snapshot(
        JNIEnv *env, jclass cls, jlong handle) {
    (void)cls;
    binding *b = (binding *)(intptr_t)handle;
    if (!b)
        return NULL;
    size_t needed = 0, cap = 16384;
    for (;;) {
        char *buf = malloc(cap);
        if (!buf)
            return NULL;
        int rc = fastp2p_client_snapshot(b->client, buf, cap, &needed);
        jbyteArray result = rc ? NULL : (*env)->NewByteArray(env, (jsize)needed - 1);
        if (result)
            (*env)->SetByteArrayRegion(env, result, 0, (jsize)needed - 1, (jbyte *)buf);
        free(buf);
        if (rc != FASTP2P_ELIMIT || needed > 1024 * 1024)
            return result;
        cap = needed * 2;
    }
}

JNIEXPORT jint JNICALL Java_top_fastp2p_cclient_NativeClient_probePeer(
        JNIEnv *env, jclass cls, jlong handle, jstring peer) {
    (void)cls;
    binding *b = (binding *)(intptr_t)handle;
    if (!b || !peer)
        return FASTP2P_EINVAL;
    const char *name = (*env)->GetStringUTFChars(env, peer, NULL);
    if (!name)
        return FASTP2P_ENOMEM;
    int rc = fastp2p_client_probe_peer(b->client, name);
    (*env)->ReleaseStringUTFChars(env, peer, name);
    return rc;
}

JNIEXPORT jint JNICALL Java_top_fastp2p_cclient_NativeClient_mobileState(
        JNIEnv *env, jclass cls, jlong handle, jlong generation, jint flags) {
    (void)env;
    (void)cls;
    binding *b = (binding *)(intptr_t)handle;
    return b && generation > 0 ?
        fastp2p_client_set_mobile_state(b->client, (uint64_t)generation, (unsigned)flags) : FASTP2P_EINVAL;
}

JNIEXPORT jint JNICALL Java_top_fastp2p_cclient_NativeClient_wake(
        JNIEnv *env, jclass cls, jlong handle) {
    (void)env;
    (void)cls;
    binding *b = (binding *)(intptr_t)handle;
    return b ? fastp2p_client_wake(b->client) : FASTP2P_EINVAL;
}

JNIEXPORT jint JNICALL Java_top_fastp2p_cclient_NativeClient_start(JNIEnv *env, jclass cls,
                                                                      jlong handle) {
    (void)cls;
    binding *b = (binding *)(intptr_t)handle;
    if (!b)
        return FASTP2P_EINVAL;
    if (!b->mobile_vpn) (void)bind_config(env, b);
    return fastp2p_client_start(b->client);
}

JNIEXPORT jint JNICALL Java_top_fastp2p_cclient_NativeClient_attachSdwanTun(
    JNIEnv *env, jclass cls, jlong handle, jint fd) {
    (void)env;
    (void)cls;
    binding *b = (binding *)(intptr_t)handle;
    return b ? fastp2p_client_attach_sdwan_tun(b->client, fd) : FASTP2P_EINVAL;
}

JNIEXPORT jint JNICALL Java_top_fastp2p_cclient_NativeClient_replaceSdwanTun(
    JNIEnv *env, jclass cls, jlong handle, jint fd) {
    (void)env;
    (void)cls;
    binding *b = (binding *)(intptr_t)handle;
    return b ? fastp2p_client_replace_sdwan_tun(b->client, fd) : FASTP2P_EINVAL;
}

JNIEXPORT jint JNICALL Java_top_fastp2p_cclient_NativeClient_sdwanDnsReady(
    JNIEnv *env, jclass cls, jlong handle) {
    (void)env;
    (void)cls;
    binding *b = (binding *)(intptr_t)handle;
    return b ? fastp2p_client_sdwan_dns_ready(b->client) : 0;
}

static int bind_config(JNIEnv *env, binding *b) {
    if (!b || !b->client)
        return FASTP2P_EINVAL;
    if (!b->config_callback && b->listener) {
        jclass listener = (*env)->GetObjectClass(env, b->listener);
        if (listener) {
            b->config_callback = (*env)->GetMethodID(env, listener, "onGatewayConfig", "(J[BJ)I");
            if ((*env)->ExceptionCheck(env)) {
                (*env)->ExceptionClear(env);
                b->config_callback = NULL;
            }
            (*env)->DeleteLocalRef(env, listener);
        }
    }
    if (b->config_callback &&
        fastp2p_client_set_config_handler(b->client, receive_config, b) == FASTP2P_OK) {
        return FASTP2P_OK;
    }
    b->config_callback = NULL;
    return fastp2p_client_set_config_path(b->client, NULL);
}

JNIEXPORT jint JNICALL Java_top_fastp2p_cclient_NativeClient_enableConfigPush(
    JNIEnv *env, jclass cls, jlong handle) {
    (void)cls;
    binding *b = (binding *)(intptr_t)handle;
    if (!b)
        return FASTP2P_EINVAL;
    int result = bind_config(env, b);
    return result < 0 ? result : fastp2p_client_config_push_supported(b->client) ? FASTP2P_OK
                                                                                 : FASTP2P_ESTATE;
}
JNIEXPORT jint JNICALL Java_top_fastp2p_cclient_NativeClient_prepareGatewayRules(
    JNIEnv *env, jclass cls, jlong handle, jbyteArray json) {
    (void)cls;
    binding *b = (binding *)(intptr_t)handle;
    if (!b || !b->receiving_config || b->rule_update || !json)
        return FASTP2P_ESTATE;
    jsize length = (*env)->GetArrayLength(env, json);
    if (length <= 0 || length > 1024 * 1024)
        return FASTP2P_EINVAL;
    char *text = malloc((size_t)length + 1);
    if (!text)
        return FASTP2P_ENOMEM;
    (*env)->GetByteArrayRegion(env, json, 0, length, (jbyte *)text);
    text[length] = 0;
    int result = FASTP2P_EINVAL;
    if (!(*env)->ExceptionCheck(env) && !memchr(text, 0, (size_t)length))
        result = fp_client_rules_prepare(b->client, text, &b->rule_update);
    free(text);
    return result;
}
JNIEXPORT jint JNICALL Java_top_fastp2p_cclient_NativeClient_step(JNIEnv *env, jclass cls,
                                                                     jlong handle) {
    (void)env;
    (void)cls;
    binding *b = (binding *)(intptr_t)handle;
    if (!b)
        return FASTP2P_EINVAL;
    int rv = fastp2p_client_step(b->client, 250);
    if (b->callback_failed)
        return FASTP2P_EIO;
    return !rv && b->restart_requested ? STEP_RESTART_REQUESTED : rv;
}
JNIEXPORT jint JNICALL Java_top_fastp2p_cclient_NativeClient_publicPort(JNIEnv *env, jclass cls,
                                                                          jlong handle) {
    (void)env;
    (void)cls;
    binding *b = (binding *)(intptr_t)handle;
    return b ? fastp2p_client_public_port(b->client) : 0;
}
JNIEXPORT void JNICALL Java_top_fastp2p_cclient_NativeClient_destroy(JNIEnv *env, jclass cls,
                                                                        jlong handle) {
    (void)cls;
    binding *b = (binding *)(intptr_t)handle;
    if (!b)
        return;
    fastp2p_client_stop(b->client);
    fastp2p_client_destroy(b->client);
    (*env)->DeleteGlobalRef(env, b->listener);
    free(b);
}
JNIEXPORT jstring JNICALL Java_top_fastp2p_cclient_NativeClient_version(JNIEnv *env,
                                                                           jclass cls) {
    (void)cls;
    return utf8_to_jstring(env, fastp2p_version());
}
JNIEXPORT jstring JNICALL Java_top_fastp2p_cclient_NativeClient_bootstrap(JNIEnv *env, jclass cls) {
    (void)cls;
    return utf8_to_jstring(env, fastp2p_default_gateway());
}

JNIEXPORT jint JNICALL Java_top_fastp2p_cclient_NativeClient_enableMobileVpn(
        JNIEnv *env, jclass cls, jlong handle) {
    (void)env; (void)cls;
    binding *b = (binding *)(intptr_t)handle;
    if (!b) return FASTP2P_EINVAL;
    int rc = fastp2p_client_enable_mobile_vpn(b->client);
    b->mobile_vpn = !rc;
    return rc;
}

JNIEXPORT jlong JNICALL Java_top_fastp2p_cclient_NativeClient_routeEpoch(
        JNIEnv *env, jclass cls, jlong handle) {
    (void)env; (void)cls;
    binding *b = (binding *)(intptr_t)handle;
    return b ? (jlong)fastp2p_client_route_epoch(b->client) : 0;
}

JNIEXPORT jint JNICALL Java_top_fastp2p_cclient_NativeClient_confirmRoutes(
        JNIEnv *env, jclass cls, jlong handle, jlong epoch, jboolean installed) {
    (void)env; (void)cls;
    binding *b = (binding *)(intptr_t)handle;
    return b ? fastp2p_client_confirm_routes(b->client, (uint64_t)epoch, installed) : FASTP2P_EINVAL;
}
