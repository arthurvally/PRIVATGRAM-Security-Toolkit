import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Test-only JCA backend. Input is the validated line protocol from verify_native.py. */
class Verify {
    static byte[] hex(String s) { return HexFormat.of().parseHex(s); }
    static byte[] join(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    static byte[] hkdf(byte[] ikm, byte[] salt, byte[] info, int len) throws Exception {
        // RFC 5869 extract and expand, using the JCA HmacSHA256 primitive.
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(salt.length == 0 ? new byte[32] : salt, "HmacSHA256"));
        byte[] prk = mac.doFinal(ikm);
        mac.init(new SecretKeySpec(prk, "HmacSHA256"));
        byte[] previous = new byte[0], out = new byte[len];
        int offset = 0;
        for (int i = 1; offset < len; i++) {
            mac.update(previous);
            mac.update(info);
            previous = mac.doFinal(new byte[]{(byte)i});
            int n = Math.min(previous.length, len - offset);
            System.arraycopy(previous, 0, out, offset, n);
            offset += n;
        }
        return out;
    }

    static Cipher gcm(int mode, byte[] key, byte[] nonce, byte[] aad) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(aad);
        return cipher;
    }

    static boolean verify(String[] f) throws Exception {
        if (f.length == 7 && f[1].equals("hkdf-sha256") && f[2].equals("derive")) {
            byte[] expected = hex(f[6]);
            if (expected.length < 1 || expected.length > 8160) throw new IllegalArgumentException();
            return Arrays.equals(hkdf(hex(f[3]), hex(f[4]), hex(f[5]), expected.length), expected);
        }
        if (f.length != 9 || !f[1].equals("aes-256-gcm") ||
            !(f[2].equals("roundtrip") || f[2].equals("reject")))
            throw new IllegalArgumentException("unknown frame");
        byte[] key = hex(f[3]), nonce = hex(f[4]), aad = hex(f[5]);
        byte[] combined = join(hex(f[6]), hex(f[7]));
        boolean reject = f[2].equals("reject");
        byte[] plaintext = hex(f[8]);
        if (!reject && !Arrays.equals(gcm(Cipher.ENCRYPT_MODE, key, nonce, aad)
                .doFinal(plaintext), combined)) return false;
        Cipher decrypt = gcm(Cipher.DECRYPT_MODE, key, nonce, aad);
        try {
            byte[] actual = decrypt.doFinal(combined);
            return !reject && Arrays.equals(actual, plaintext);
        } catch (AEADBadTagException e) {
            return reject;
        }
    }

    public static void main(String[] args) throws Exception {
        try (var input = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = input.readLine()) != null) {
                String[] fields = line.split("\\t", -1);
                System.out.println(fields[0] + "\t" + (verify(fields) ? "PASS" : "FAIL"));
            }
        }
    }
}
