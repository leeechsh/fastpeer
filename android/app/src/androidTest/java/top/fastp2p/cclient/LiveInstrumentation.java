package top.fastp2p.cclient;

import android.app.Instrumentation;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import org.json.JSONObject;

public final class LiveInstrumentation extends Instrumentation {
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
            require(NativeClient.enableConfigPush(handle) == 0);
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
            if ("true".equals(arguments.getString("mobileSmoke"))) {
                mobileSmoke(context);
                result.putBoolean("success", true);
                finish(-1, result);
                return;
            }
            String token = arguments.getString("token", "");
            require(token.matches("[1-9][0-9]{15}") && NativeClient.version().equals(
                context.getPackageManager().getPackageInfo(context.getPackageName(), 0).versionName));
            boolean migrate = "true".equals(arguments.getString("migrate", "false"));
            String oldIdentity = SecretStore.preferences(context).getString("deviceID", "");
            String oldGateway = SecretStore.gatewayIdentity(context);
            Bootstrap bootstrap = Bootstrap.decode(context, token, migrate);
            if (migrate && !oldGateway.isEmpty() && !oldGateway.equals(bootstrap.fingerprint)) {
                boolean refused = false;
                try { Bootstrap.decode(context, token); } catch (IllegalArgumentException expected) { refused = true; }
                require(refused);
                require(SecretStore.gatewayIdentity(context).equals(oldGateway));
                result.putBoolean("migration_requires_explicit_flag", true);
            }
            require(bootstrap.ca.isEmpty() == new JSONObject(bootstrap.config).has("CACertBuiltin"));
            Intent start = new Intent(context, InstallActivity.class).putExtra("token", token)
                .putExtra("migrate", migrate)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            if (migrate) InstallActivity.authorizeMigrate(token);
            startActivitySync(start);
            long deadline = System.currentTimeMillis() + 40000;
            while ((!SecretStore.enrolled(context) || FastP2PService.state != 2) && System.currentTimeMillis() < deadline) Thread.sleep(100);
            require(FastP2PService.running && FastP2PService.state == 2 && SecretStore.enrolled(context));
            require(!SecretStore.token(context).isEmpty() && SecretStore.configFile(context).isFile());
            require(SecretStore.gatewayIdentity(context).equals(bootstrap.fingerprint));
            if (!oldIdentity.isEmpty()) {
                require(SecretStore.preferences(context).getString("deviceID", "").equals(oldIdentity));
                result.putBoolean("existing_device_identity_preserved", true);
            }
            result.putBoolean("token_only_headless_enrollment", true);
            context.startService(new Intent(context, FastP2PService.class).setAction(FastP2PService.STOP));
            deadline = System.currentTimeMillis() + 10000;
            while (FastP2PService.running && System.currentTimeMillis() < deadline) Thread.sleep(100);
            require(!FastP2PService.running);
            startActivitySync(new Intent(context, InstallActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            deadline = System.currentTimeMillis() + 30000;
            while (FastP2PService.state != 2 && System.currentTimeMillis() < deadline) Thread.sleep(100);
            require(FastP2PService.running && FastP2PService.state == 2);
            result.putBoolean("encrypted_profile_reconnects_without_token", true);
            result.putBoolean("success", true); finish(-1, result);
        } catch (Throwable error) { result.putBoolean("success", false); finish(0, result); }
        finally { context.startService(new Intent(context, FastP2PService.class).setAction(FastP2PService.STOP)); }
    }
}
