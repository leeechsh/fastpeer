package top.fastp2p.cclient;

import android.app.Instrumentation;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import org.json.JSONObject;

public final class MobileInstrumentation extends Instrumentation {
    private Bundle arguments;
    @Override public void onCreate(Bundle bundle) { arguments = bundle; start(); }
    private static void require(boolean value) { if (!value) throw new AssertionError("fastp2p device validation failed"); }
    public void onNativeEvent(int type, int state, int code, String id, String message) {}
    public int onGatewayConfig(long handle, byte[] json, long revision) { return -1; }

    // Opt-in test for an isolated debug installation. No gateway or VPN permission.
    private void mobileSmoke(Context context) throws Exception {
        byte[] first = SecretStore.enrollmentSeed(context, "test-mobile-a");
        byte[] again = SecretStore.enrollmentSeed(context, "test-mobile-a");
        byte[] other = SecretStore.enrollmentSeed(context, "test-mobile-b");
        JSONObject network = new JSONObject().put("Node", "mobileTest").put("ServerHost", "127.0.0.1");
        byte[] profile = new JSONObject().put("network", network).toString()
                .getBytes(java.nio.charset.StandardCharsets.UTF_8);
        long handle = NativeClient.create(profile, "1", null, this);
        try {
            require(handle != 0 && java.util.Arrays.equals(first, again) && !java.util.Arrays.equals(first, other));
            require(NativeClient.setEnrollmentSeed(handle, first) == 0);
            require(NativeClient.enableMobileVpn(handle) == 0);
            require(NativeClient.mobileState(handle, 1, 0) == 0 && NativeClient.start(handle) == 0);
            require(NativeClient.mobileState(handle, 2, 9) == 0);
            require(NativeClient.mobileState(handle, 1, 1) != 0);
            require(NativeClient.wake(handle) == 0 && NativeClient.step(handle) == 0);
            JSONObject status = new JSONObject(new String(NativeClient.snapshot(handle),
                    java.nio.charset.StandardCharsets.UTF_8));
            require(status.getInt("paused") == 1 && status.getInt("gatewayOnline") == 0);
            require(status.getInt("pathGeneration") == 2 && status.getInt("clientBytes") < 4194304);
            require(NativeClient.probePeer(handle, "noSuchPeer") != 0);
        } finally {
            java.util.Arrays.fill(first, (byte)0);
            java.util.Arrays.fill(again, (byte)0);
            java.util.Arrays.fill(other, (byte)0);
            if (handle != 0) NativeClient.destroy(handle);
        }
    }

    @Override public void onStart() {
        Bundle result = new Bundle();
        Context context = getTargetContext();
        try {
            mobileSmoke(context);
            result.putBoolean("success", true);
            finish(-1, result);
        } catch (Throwable error) { result.putBoolean("success", false); finish(0, result); }
    }
}
