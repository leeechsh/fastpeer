package top.fastp2p.cclient;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import org.json.JSONArray;
import org.json.JSONObject;

/** The activity never receives a native handle. Only the owner thread calls the SDK. */
public final class MobileService extends VpnService {
    private static final String STOP = "cc.cslee.fastpeer.STOP";
    private static final String CHANNEL = "mesh";
    private static final AtomicReference<String> enrollment = new AtomicReference<>();
    private static final AtomicLong sessions = new AtomicLong();
    private static volatile MobileService current;
    private static volatile String last = "{}";
    private final AtomicBoolean stopping = new AtomicBoolean();
    private final AtomicBoolean refresh = new AtomicBoolean(true);
    private final AtomicReference<String> probe = new AtomicReference<>();
    private volatile UnderlayNetwork monitor;
    private long session;
    private String label;
    private ParcelFileDescriptor tun;

    static void connect(Context context, String code) {
        if (current != null) return;
        enrollment.set(code);
        try { context.startForegroundService(new Intent(context, MobileService.class)); }
        catch (RuntimeException e) { enrollment.set(null); throw e; }
    }

    static void disconnect() {
        enrollment.set(null);
        MobileService service = current;
        if (service != null) service.cancel();
    }

    static String snapshot() {
        MobileService service = current;
        if (service != null && !service.refresh.getAndSet(true)) service.signal();
        return last;
    }

    static void probe(long generation, String peer) {
        MobileService service = current;
        if (service == null || generation != service.session || !peer.matches("[A-Za-z0-9_-]{8,31}")) return;
        service.probe.set(peer);
        service.signal();
    }

    private void signal() {
        UnderlayNetwork m = monitor;
        if (m != null) m.signal();
    }

    private void cancel() {
        stopping.set(true);
        signal();
    }

    private Notification notification(String status) {
        Intent open = new Intent(this, MobileActivity.class);
        Intent stop = new Intent(this, MobileService.class).setAction(STOP);
        return new Notification.Builder(this, CHANNEL).setSmallIcon(android.R.drawable.stat_sys_upload_done)
            .setContentTitle("FastPeer").setContentText(status).setOngoing(true).setOnlyAlertOnce(true)
            .setContentIntent(PendingIntent.getActivity(this, 0, open, PendingIntent.FLAG_IMMUTABLE))
            .addAction(new Notification.Action.Builder(null, "断开",
                    PendingIntent.getService(this, 1, stop, PendingIntent.FLAG_IMMUTABLE)).build()).build();
    }

    @Override public int onStartCommand(Intent intent, int flags, int id) {
        if (intent == null || STOP.equals(intent.getAction())) {
            cancel();
            if (current != this) stopSelf();
            return START_NOT_STICKY;
        }
        String code = enrollment.getAndSet(null);
        if (current != null) return START_NOT_STICKY;
        NotificationManager nm = getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel(CHANNEL, "组网连接", NotificationManager.IMPORTANCE_LOW));
        startForeground(1, notification("正在连接"));
        session = sessions.incrementAndGet();
        current = this;
        new Thread(() -> runOwner(code), "fastpeer-vpn").start();
        return START_NOT_STICKY;
    }

    public void onNativeEvent(int type, int state, int error, String id, String message) {
        if (type == 0) refresh.set(true);
    }

    private static void check(int rc) throws IOException {
        if (rc != 0) throw new IOException("SDK");
    }

    private void closeTun() {
        if (tun != null) {
            try { tun.close(); } catch (IOException ignored) {}
            tun = null;
        }
    }

    private void install(long client, long epoch, JSONObject state) throws Exception {
        closeTun();
        if (state.optInt("installPending") != 1) return;
        try {
            if (stopping.get() || prepare(this) != null) throw new IOException("VPN");
            Builder builder = new Builder().setSession("FastPeer").setMtu(1280)
                    .addAddress(state.getString("localIP"), 32)
                    .addDisallowedApplication(getPackageName());
            JSONArray routes = state.getJSONArray("routes");
            if (routes.length() == 0 || routes.length() > 32) throw new IOException("routes");
            for (int i = 0; i < routes.length(); ++i) {
                String route = routes.getString(i);
                if (!route.endsWith("/32")) throw new IOException("prefix");
                builder.addRoute(route.substring(0, route.length() - 3), 32);
            }
            tun = builder.establish();
            if (tun == null || stopping.get()) throw new IOException("VPN");
            check(NativeClient.replaceSdwanTun(client, tun.getFd()));
        } catch (Exception e) {
            NativeClient.confirmRoutes(client, epoch, false);
            throw e;
        }
        check(NativeClient.confirmRoutes(client, epoch, true));
    }

    private static JSONObject read(long client) throws Exception {
        return new JSONObject(new String(NativeClient.snapshot(client), StandardCharsets.UTF_8));
    }

    private void publish(JSONObject status, String message, boolean running) throws Exception {
        if (current != this) return;
        last = status.put("session", session).put("running", running).put("vpn", tun != null)
                .put("message", message).toString();
        if (running && !message.equals(label)) {
            label = message;
            getSystemService(NotificationManager.class).notify(1, notification(message));
        }
    }

    private void runOwner(String code) {
        long client = 0;
        String error = "";
        UnderlayNetwork net = new UnderlayNetwork(this, false);
        try {
            if (prepare(this) != null) throw new IOException("permission");
            String key = code == null ? SecretStore.token(this) : code;
            Bootstrap profile = Bootstrap.decode(this, key, code != null);
            JSONObject base = new JSONObject(profile.config);
            // New profile only. The gateway issues the current peer list on every login.
            JSONObject config = new JSONObject().put("network", base.getJSONObject("network"));
            if (base.has("CACertBuiltin")) config.put("CACertBuiltin", base.get("CACertBuiltin"));
            client = NativeClient.create(config.toString().getBytes(StandardCharsets.UTF_8),
                    profile.token, profile.ca.isEmpty() ? null : profile.ca, this);
            if (client == 0) throw new IOException("profile");
            byte[] seed = SecretStore.enrollmentSeed(this, Bootstrap.digest(profile.fingerprint + "\n" + key));
            try { check(NativeClient.setEnrollmentSeed(client, seed)); }
            finally { Arrays.fill(seed, (byte)0); }
            check(NativeClient.enableMobileVpn(client));
            net.start(client);
            monitor = net;
            if (stopping.get()) return;
            check(NativeClient.start(client));
            long epoch = 0, deadline = SystemClock.elapsedRealtime() + 45000;
            boolean saved = false;
            while (!stopping.get()) {
                net.refresh(client);
                String peer = probe.getAndSet(null);
                if (peer != null) NativeClient.probePeer(client, peer);
                check(NativeClient.step(client));
                if (stopping.get()) break;
                long next = NativeClient.routeEpoch(client);
                if (refresh.getAndSet(false) || next != epoch || peer != null) {
                    if (next != epoch) {
                        epoch = next;
                        install(client, epoch, read(client));
                    }
                    JSONObject snapshot = read(client);
                    boolean online = snapshot.optInt("gatewayOnline") != 0;
                    if (online && !saved) {
                        SecretStore.saveEnrollment(this, profile.token, config.toString(), profile.ca, profile.fingerprint);
                        saved = true;
                    }
                    String state = tun != null ? "已连接" : !online ? "正在连接网关" :
                            snapshot.optInt("admitted") == 1 ? "等待分配组网地址" : "等待审批或组网配置";
                    publish(snapshot, state, true);
                }
                if (!saved && SystemClock.elapsedRealtime() > deadline) {
                    error = "网关连接超时，请检查网络和接入码";
                    break;
                }
            }
        } catch (Exception failure) {
            error = "连接失败，请检查接入码、网络和 VPN 授权";
        } finally {
            monitor = null;
            try { net.close(); } catch (RuntimeException ignored) {}
            if (client != 0) NativeClient.destroy(client);
            closeTun();
            String reason = stopping.get() ? "" : error;
            new Handler(Looper.getMainLooper()).post(() -> {
                if (current != this) return;
                try { publish(new JSONObject(), reason, false); } catch (Exception ignored) {}
                current = null;
                stopForeground(STOP_FOREGROUND_REMOVE);
                stopSelf();
            });
        }
    }

    @Override public void onRevoke() { cancel(); }
    @Override public void onDestroy() { cancel(); super.onDestroy(); }
}
