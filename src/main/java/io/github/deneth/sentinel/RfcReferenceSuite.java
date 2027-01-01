package io.github.deneth.sentinel;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;

/**
 * Zero-Dependency Pure Java (java.base) Reference Implementation of:
 * 1. IETF RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF-SHA512)
 * 2. IETF RFC 6238: Time-Based One-Time Password (TOTP) with Constant-Time Verification
 */
public final class RfcReferenceSuite {

    private static final String HMAC_SHA512 = "HmacSHA512";
    private static final String HMAC_SHA256 = "HmacSHA256";
    private static final int[] DIGITS_POWER = {1, 10, 100, 1000, 10000, 100000, 1000000, 10000000, 100000000};

    private RfcReferenceSuite() {}

    /**
     * IETF RFC 5869 Section 2.2: HKDF-Extract(salt, IKM) -> PRK
     */
    public static byte[] hkdfExtract(byte[] salt, byte[] ikm) throws GeneralSecurityException {
        byte[] effectiveSalt = (salt == null || salt.length == 0) ? new byte[64] : salt;
        Mac mac = Mac.getInstance(HMAC_SHA512);
        mac.init(new SecretKeySpec(effectiveSalt, HMAC_SHA512));
        return mac.doFinal(ikm);
    }

    /**
     * IETF RFC 5869 Section 2.3: HKDF-Expand(PRK, info, L) -> OKM
     */
    public static byte[] hkdfExpand(byte[] prk, byte[] info, int outputLength) throws GeneralSecurityException {
        if (outputLength <= 0 || outputLength > 255 * 64) {
            throw new IllegalArgumentException("Invalid OKM length per RFC 5869 Section 2.3.");
        }
        Mac mac = Mac.getInstance(HMAC_SHA512);
        mac.init(new SecretKeySpec(prk, HMAC_SHA512));

        int n = (outputLength + 63) / 64;
        byte[] okm = new byte[outputLength];
        byte[] previousT = new byte[0];
        int offset = 0;

        for (int i = 1; i <= n; i++) {
            mac.reset();
            mac.update(previousT);
            if (info != null) mac.update(info);
            mac.update((byte) i);
            previousT = mac.doFinal();

            int copyLen = Math.min(64, outputLength - offset);
            System.arraycopy(previousT, 0, okm, offset, copyLen);
            offset += copyLen;
        }
        Arrays.fill(previousT, (byte) 0); // Zeroize intermediate chaining state
        return okm;
    }

    /**
     * IETF RFC 6238: Generate 6-digit or 8-digit TOTP using HMAC-SHA256
     */
    public static String generateTotp(byte[] secretKey, long unixTimeSeconds, int digits) throws GeneralSecurityException {
        if (digits < 6 || digits > 8) {
            throw new IllegalArgumentException("Digits must be between 6 and 8 per RFC 4226/6238.");
        }
        long counter = Math.floorDiv(unixTimeSeconds, 30L);
        byte[] timeBytes = ByteBuffer.allocate(8).putLong(counter).array();

        Mac mac = Mac.getInstance(HMAC_SHA256);
        mac.init(new SecretKeySpec(secretKey, HMAC_SHA256));
        byte[] hash = mac.doFinal(timeBytes);

        int offset = hash[hash.length - 1] & 0x0F;
        int binary = ((hash[offset] & 0x7F) << 24)
                   | ((hash[offset + 1] & 0xFF) << 16)
                   | ((hash[offset + 2] & 0xFF) << 8)
                   | (hash[offset + 3] & 0xFF);

        int otp = binary % DIGITS_POWER[digits];
        Arrays.fill(hash, (byte) 0);
        return String.format("%0" + digits + "d", otp);
    }

    /**
     * Side-channel resistant constant-time TOTP verification (prevents timing attacks)
     */
    public static boolean verifyTotpConstantTime(byte[] secretKey, long unixTimeSeconds, String candidateOtp)
            throws GeneralSecurityException {
        String expected = generateTotp(secretKey, unixTimeSeconds, candidateOtp.length());
        return MessageDigest.isEqual(expected.getBytes(), candidateOtp.getBytes());
    }
}
