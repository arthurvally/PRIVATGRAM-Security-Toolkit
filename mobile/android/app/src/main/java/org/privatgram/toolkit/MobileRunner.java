package org.privatgram.toolkit;

import android.content.Context;
import android.os.Build;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HashSet;
import java.util.Locale;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

final class MobileRunner {
    static byte[] readAsset(Context context, String name) throws Exception {
        try (InputStream in = context.getAssets().open(name); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[8192];
            for (int n; (n = in.read(buffer)) != -1;) {
                out.write(buffer, 0, n);
                if (out.size() > 1024 * 1024) throw new IllegalArgumentException("oversize bundled asset");
            }
            return out.toByteArray();
        }
    }
    static String hex(byte[] bytes) {
        StringBuilder result = new StringBuilder();
        for (byte b : bytes) result.append(String.format(Locale.ROOT, "%02x", b & 255));
        return result.toString();
    }
    static boolean emulator() {
        return Build.FINGERPRINT.startsWith("generic") || Build.FINGERPRINT.contains("sdk_gphone")
                || Build.MODEL.contains("Emulator") || Build.MODEL.contains("Android SDK")
                || Build.HARDWARE.contains("ranchu") || Build.HARDWARE.contains("goldfish")
                || Build.PRODUCT.contains("sdk_gphone") || Build.PRODUCT.startsWith("sdk");
    }
    static JSONObject run(Context context) throws Exception {
        JSONObject meta = new JSONObject(new String(readAsset(context, "manifest.json"), StandardCharsets.UTF_8));
        byte[] bytes = readAsset(context, "vectors.tsv");
        String digest = hex(MessageDigest.getInstance("SHA-256").digest(bytes));
        if (!digest.equals(meta.getString("fixture_sha256"))) throw new IllegalStateException("bundle digest mismatch");
        String[] lines = new String(bytes, StandardCharsets.US_ASCII).split("\n", -1);
        if (lines.length != meta.getInt("total") + 1 || !lines[lines.length-1].isEmpty())
            throw new IllegalStateException("bundle case count mismatch");
        HashSet<String> seen = new HashSet<>();
        JSONArray results = new JSONArray();
        int passed = 0, failed = 0, errors = 0;
        for (int i = 0; i < lines.length-1; i++) {
            String[] fields = lines[i].split("\t", -1);
            if (!seen.add(fields[0])) throw new IllegalStateException("duplicate case");
            String status;
            try {
                if (VectorCore.verify(fields)) { status = "pass"; passed++; }
                else { status = "fail"; failed++; }
            } catch (Exception error) { status = "error"; errors++; }
            results.put(new JSONObject().put("id", fields[0]).put("status", status));
        }
        // Probe the same default providers after initialization, not an arbitrary installed provider.
        String provider;
        try {
            Cipher cipher = VectorCore.gcm(Cipher.ENCRYPT_MODE, new byte[32], new byte[12], new byte[0]);
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(new byte[32], "HmacSHA256"));
            provider = "AES-GCM:" + cipher.getProvider().getName() + "; HMAC:" + mac.getProvider().getName();
        } catch (Exception error) { provider = "provider initialization failed"; }
        return new JSONObject().put("schema", "pst-mobile-report-v1")
                .put("version", meta.getString("version")).put("fixture_sha256", digest)
                .put("platform", "android").put("environment", emulator() ? "emulator" : "device-reported")
                .put("os_version", Build.VERSION.RELEASE).put("api_level", Build.VERSION.SDK_INT)
                .put("provider", provider).put("total", results.length())
                .put("passed", passed).put("failed", failed).put("errors", errors).put("results", results);
    }
}
