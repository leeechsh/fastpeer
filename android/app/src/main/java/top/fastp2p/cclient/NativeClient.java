package top.fastp2p.cclient;

final class NativeClient {
    static final int STEP_RESTART_REQUESTED = 1;
    static { System.loadLibrary("fastp2p_jni"); }
    private NativeClient() {}
    static native long create(byte[] jsonUtf8, String decimalToken, String caPath, Object listener);
    static native void setUnderlayNetwork(int family, long network, int index);
    static native int setEnrollmentSeed(long handle, byte[] seed);
    static native byte[] snapshot(long handle);
    static native int probePeer(long handle, String peer);
    static native int mobileState(long handle, long generation, int flags);
    static native int wake(long handle);
    static native int enableMobileVpn(long handle);
    static native long routeEpoch(long handle);
    static native int confirmRoutes(long handle, long epoch, boolean installed);
    static native int start(long handle);
    static native int attachSdwanTun(long handle, int fd);
    static native int replaceSdwanTun(long handle, int fd);
    static native int sdwanDnsReady(long handle);
    static native int enableConfigPush(long handle);
    static native int prepareGatewayRules(long handle, byte[] jsonUtf8);
    static native int publicPort(long handle);
    static native int step(long handle);
    static native void destroy(long handle);
    static native String version();
    static native String bootstrap();
}
