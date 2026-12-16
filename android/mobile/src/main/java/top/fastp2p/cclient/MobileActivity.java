package top.fastp2p.cclient;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.WindowManager;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.widget.FrameLayout;
import android.widget.EditText;
import java.util.Map;
import dev.oneo.nsgo.NsgoView;
import android.widget.Toast;


public final class MobileActivity extends Activity {
    private final Handler main = new Handler(Looper.getMainLooper());
    private String pending;
    private boolean authorizing;
    private NsgoView screen;
    private static final int VPN = 2048;
    private final Runnable tick = new Runnable() {
        public void run() {
            screen.send("status", MobileService.snapshot());
            main.postDelayed(this, 2000);
        }
    };

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        FrameLayout root = new FrameLayout(this);
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            v.setPadding(insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
                    insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom());
            return insets;
        });
        screen = new NsgoView(this);
        screen.handle("status", (value, reply) -> reply.resolve(MobileService.snapshot()));
        screen.handle("connect", (value, reply) -> connect());
        screen.handle("enroll", (value, reply) -> askCode());
        screen.handle("disconnect", (value, reply) -> MobileService.disconnect());
        screen.handle("copy", (value, reply) -> {
            if (!(value instanceof String) || !android.util.Patterns.IP_ADDRESS.matcher((String)value).matches()) return;
            getSystemService(ClipboardManager.class).setPrimaryClip(ClipData.newPlainText("FastPeer", (String)value));
            if (android.os.Build.VERSION.SDK_INT < 33) toast("已复制地址");
        });
        screen.handle("probe", (value, reply) -> {
            if (!(value instanceof Map)) return;
            Map<?, ?> request = (Map<?, ?>)value;
            Object name = request.get("peer"), epoch = request.get("session");
            if (name instanceof String && epoch instanceof Number)
                MobileService.probe(((Number)epoch).longValue(), (String)name);
        });
        root.addView(screen);
        setContentView(root);
    }

    private void connect() {
        if (SecretStore.enrolled(this)) authorize(null);
        else askCode();
    }

    // Credentials stay in a native, non-restorable input. They never enter the Go bridge.
    private void askCode() {
        EditText field = new EditText(this);
        field.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD);
        field.setSaveEnabled(false);
        field.setImportantForAutofill(EditText.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        field.setHint("16 位接入码");
        AlertDialog dialog = new AlertDialog.Builder(this).setTitle("接入 FastPeer").setView(field)
                .setNegativeButton("取消", null).setPositiveButton("继续", null).create();
        dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        dialog.setOnDismissListener(d -> field.getText().clear());
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            String code = field.getText().toString();
            if (!code.matches("[1-9][0-9]{15}")) { field.setError("需要完整的 16 位接入码"); return; }
            dialog.dismiss();
            authorize(code);
        });
    }

    private void authorize(String code) {
        if (authorizing) return;
        pending = code;
        authorizing = true;
        Intent request = VpnService.prepare(this);
        if (request == null) startVpn();
        else startActivityForResult(request, VPN);
    }

    private void startVpn() {
        try { MobileService.connect(this, pending); }
        catch (Exception failure) { toast("无法启动系统 VPN"); }
        finally { pending = null; authorizing = false; }
    }

    private void toast(String message) { Toast.makeText(this, message, Toast.LENGTH_SHORT).show(); }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request != VPN) { screen.activityResult(request, result, data); return; }
        if (!authorizing) return;
        if (result == RESULT_OK) startVpn();
        else { pending = null; authorizing = false; toast("未授权 VPN"); }
    }
    @Override protected void onDestroy() { screen.stop(); super.onDestroy(); }
    @Override protected void onResume() { super.onResume(); main.post(tick); }
    @Override protected void onPause() { main.removeCallbacks(tick); super.onPause(); }
}
