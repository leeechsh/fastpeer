package top.fastp2p.cclient;

import android.content.BroadcastReceiver;
import android.content.Intent;
import android.content.IntentFilter;
import android.net.NetworkRequest;
import android.os.PowerManager;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;
import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;
import android.os.SystemClock;

import java.net.Inet4Address;
import java.net.NetworkInterface;
import java.net.SocketException;

/** Supplies per-family egress to native peer sockets on the client's step thread. */
final class UnderlayNetwork {
    private final ConnectivityManager cm;
    private final boolean system;
    private final Context context;
    private final PowerManager power;
    private final AtomicBoolean dirty = new AtomicBoolean(true);
    private long next, generation, handle;
    private boolean listening, receiving;
    private String[] previous;
    private int lastFlags = -1;

    // Binder notifications only mark dirty and signal a stable pipe. The
    // owner recomputes current routes, never trusting a late lost event.
    private final ConnectivityManager.NetworkCallback callback = new ConnectivityManager.NetworkCallback() {
        @Override public void onAvailable(Network n) { changed(); }
        @Override public void onLost(Network n) { changed(); }
        @Override public void onLinkPropertiesChanged(Network n, LinkProperties p) { changed(); }
        @Override public void onCapabilitiesChanged(Network n, NetworkCapabilities c) { changed(); }
    };
    private final BroadcastReceiver receiver = new BroadcastReceiver() {
        @Override public void onReceive(Context c, Intent i) { changed(); }
    };

    UnderlayNetwork(Context ctx, boolean system) {
        cm = ctx.getSystemService(ConnectivityManager.class);
        power = ctx.getSystemService(PowerManager.class);
        this.context = ctx;
        this.system = system;
    }

    void start(long client) {
        refresh(client);
        synchronized (this) { handle = client; }
        try {
            cm.registerNetworkCallback(new NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build(), callback);
            listening = true;
            IntentFilter events = new IntentFilter(PowerManager.ACTION_POWER_SAVE_MODE_CHANGED);
            events.addAction(Intent.ACTION_SCREEN_ON);
            events.addAction(Intent.ACTION_SCREEN_OFF);
            if (android.os.Build.VERSION.SDK_INT >= 33)
                context.registerReceiver(receiver, events, Context.RECEIVER_NOT_EXPORTED);
            else context.registerReceiver(receiver, events);
            receiving = true;
        } catch (RuntimeException unavailable) {
            // Limited callback quota or restricted broadcasts. Poll as fallback.
        }
        dirty.set(true);
    }

    synchronized void signal() {
        if (handle != 0) NativeClient.wake(handle);
    }

    private synchronized void changed() {
        if (handle != 0 && !dirty.getAndSet(true)) NativeClient.wake(handle);
    }

    void close() {
        synchronized (this) { handle = 0; }
        try {
            if (listening) cm.unregisterNetworkCallback(callback);
        } finally {
            if (receiving) context.unregisterReceiver(receiver);
        }
        listening = receiving = false;
    }

    @SuppressWarnings("deprecation")
    void refresh(long client) {
        long now = SystemClock.elapsedRealtime();
        if (!dirty.getAndSet(false) && now < next) return;
        next = now + (listening && receiving ? 60000L : 2000L);
        String[] paths = new String[2];
        long[] handles = new long[2];
        int[] indices = new int[2], scores = {-1, -1};
        Network active = cm.getActiveNetwork();
        for (Network net : cm.getAllNetworks()) {
            NetworkCapabilities caps = cm.getNetworkCapabilities(net);
            if (caps == null || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue;
            LinkProperties link = cm.getLinkProperties(net);
            if (link == null) continue;
            int score = (net.equals(active) ? 4 : 0)
                    + (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) ? 2 : 0)
                    + (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) ? 1 : 0);
            long handle = net.getNetworkHandle();
            for (RouteInfo route : link.getRoutes()) {
                if (!route.isDefaultRoute()) continue;
                int f = route.getDestination().getAddress() instanceof Inet4Address ? 0 : 1;
                if (score < scores[f] || (score == scores[f] && handle >= handles[f])) continue;
                String name = route.getInterface();
                if (name == null) name = link.getInterfaceName();
                if (name == null) continue;
                try {
                    NetworkInterface iface = NetworkInterface.getByName(name);
                    if (iface == null || iface.getIndex() <= 0) continue;
                    scores[f] = score;
                    indices[f] = iface.getIndex();
                    handles[f] = handle;
                    paths[f] = handle + "/" + indices[f] + "/" + link.getLinkAddresses()
                            + "/" + route.getGateway();
                } catch (SocketException ignored) { /* Link disappeared during handover. */ }
            }
        }
        int nextFlags = flags(paths);
        if (!Arrays.equals(paths, previous)) {
            ++generation;
            previous = paths;
            if (system) NativeClient.setUnderlayNetwork(-1, 0L, 0);
            else for (int f = 0; f < 2; ++f)
                NativeClient.setUnderlayNetwork(f, handles[f], indices[f]);
        } else if (lastFlags == nextFlags) {
            return;
        }
        lastFlags = nextFlags;
        if (NativeClient.mobileState(client, generation, lastFlags) != 0)
            throw new IllegalStateException("移动网络切换失败");
    }

    private int flags(String[] paths) {
        int online = paths[0] != null || paths[1] != null ? 1 : 0;
        return online | (power.isInteractive() ? 0 : 2) | (power.isPowerSaveMode() ? 4 : 0);
    }
}
