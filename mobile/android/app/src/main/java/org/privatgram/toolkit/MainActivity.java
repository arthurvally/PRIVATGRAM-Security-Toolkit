package org.privatgram.toolkit;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.view.View;
import org.json.JSONObject;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;

public final class MainActivity extends Activity {
    private TextView status;
    private Button run, share;
    private String report;
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        int padding = (int)(24 * getResources().getDisplayMetrics().density);
        layout.setPadding(padding, padding * 2, padding, padding);
        TextView title = new TextView(this);
        title.setText("PRIVATGRAM Security Toolkit");
        title.setTextSize(25);
        layout.addView(title);
        status = new TextView(this);
        status.setText("Offline synthetic AES-GCM / HKDF tests. No personal data or network access.");
        status.setTextSize(16);
        layout.addView(status);
        run = new Button(this);
        run.setText("Run 292 tests");
        run.setOnClickListener(v -> execute());
        layout.addView(run);
        share = new Button(this);
        share.setText("Share JSON report");
        share.setEnabled(false);
        share.setOnClickListener(v -> {
            Intent send = new Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, report);
            startActivity(Intent.createChooser(send, "Share synthetic test report"));
        });
        layout.addView(share);
        setContentView(layout);
        if (getIntent().getBooleanExtra("autorun", false)) execute();
    }
    private void execute() {
        run.setEnabled(false);
        share.setEnabled(false);
        report = null;
        status.setText("Running tests…");
        android.util.Log.i("PSTMobile", "Starting public mobile corpus");
        new Thread(() -> {
            File target = new File(getFilesDir(), "pst-mobile-report.json");
            File temporary = new File(getFilesDir(), "pst-mobile-report.tmp");
            try {
                if (target.exists() && !target.delete()) throw new IllegalStateException("cannot clear old report");
                JSONObject result = MobileRunner.run(this);
                String json = result.toString(2);
                try (FileOutputStream out = new FileOutputStream(temporary)) {
                    out.write(json.getBytes(StandardCharsets.UTF_8));
                }
                if (!temporary.renameTo(target)) throw new IllegalStateException("cannot publish report");
                android.util.Log.i("PSTMobile", "Report written: " + result.optInt("passed") + "/" + result.optInt("total"));
                runOnUiThread(() -> {
                    report = json;
                    status.setText(result.optInt("passed") + "/" + result.optInt("total")
                            + " passed • " + result.optInt("failed") + " mismatches • "
                            + result.optInt("errors") + " errors\n" + result.optString("provider")
                            + "\n" + result.optString("environment"));
                    run.setEnabled(true);
                    share.setEnabled(true);
                });
            } catch (Exception error) {
                android.util.Log.e("PSTMobile", "Test execution error", error);
                temporary.delete();
                runOnUiThread(() -> { status.setText("Test execution error: " + error.getClass().getSimpleName()); run.setEnabled(true); });
            }
        }).start();
    }
}
