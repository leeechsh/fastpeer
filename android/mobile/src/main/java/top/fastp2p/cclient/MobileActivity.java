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
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;
import org.json.JSONObject;

public final class MobileActivity extends Activity {
    private final Handler main = new Handler(Looper.getMainLooper());
    private String pending;
    private boolean authorizing;
    private TextView state;
    private static final int VPN = 2048;
    private final Runnable tick = new Runnable() {
        public void run() {
            try { render(new JSONObject(MobileService.snapshot())); }
            catch (Exception ignored) { toast("读取连接状态失败"); }
            main.postDelayed(this, 2000);
        }
    };

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        state = new TextView(this);
        layout.addView(state);
        String[] names = {"连接", "输入接入码", "断开"};
        for (int i = 0; i < names.length; i++) {
            Button b = new Button(this);
            b.setText(names[i]);
            final int action = i;
            b.setOnClickListener(v -> {
                if (action == 2) MobileService.disconnect();
                else if (action == 1) askCode();
                else connect();
            });
            layout.addView(b);
        }
        setContentView(layout);
    }

    private void render(JSONObject value) {
        state.setText(value.optString("message", "未连接") + " " + value.optString("localIP", ""));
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
        if (request != VPN || !authorizing) return;
        if (result == RESULT_OK) startVpn();
        else { pending = null; authorizing = false; toast("未授权 VPN"); }
    }
    @Override protected void onResume() { super.onResume(); main.post(tick); }
    @Override protected void onPause() { main.removeCallbacks(tick); super.onPause(); }
}
