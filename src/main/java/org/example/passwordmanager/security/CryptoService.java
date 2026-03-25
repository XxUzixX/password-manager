package org.example.passwordmanager.security;

import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;
import java.util.Base64;

@Service
public class CryptoService {

    private static final SecureRandom RNG = new SecureRandom();
    private static final int NONCE_LEN = 12; // standard dla GCM
    private static final int TAG_BITS = 128;

    private final SecretKey key;

    public CryptoService() {
        String b64 = System.getenv("APP_ENC_KEY");
        if (b64 == null || b64.isBlank()) {
            throw new IllegalStateException("Missing APP_ENC_KEY env var (Base64-encoded 32-byte key).");
        }
        byte[] raw = Base64.getDecoder().decode(b64);
        if (raw.length != 32) {
            throw new IllegalStateException("APP_ENC_KEY must decode to 32 bytes (AES-256).");
        }
        this.key = new SecretKeySpec(raw, "AES");
    }

    public Encrypted encrypt(String plaintext) {
        try {
            byte[] nonce = new byte[NONCE_LEN];
            RNG.nextBytes(nonce);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, nonce));
            byte[] ct = cipher.doFinal(plaintext.getBytes(java.nio.charset.StandardCharsets.UTF_8));

            return new Encrypted(
                    Base64.getEncoder().encodeToString(ct),
                    Base64.getEncoder().encodeToString(nonce)
            );
        } catch (Exception e) {
            throw new IllegalStateException("Encryption failed", e);
        }
    }

    public String decrypt(String ciphertextB64, String nonceB64) {
        try {
            byte[] ct = Base64.getDecoder().decode(ciphertextB64);
            byte[] nonce = Base64.getDecoder().decode(nonceB64);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, nonce));
            byte[] pt = cipher.doFinal(ct);

            return new String(pt, java.nio.charset.StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new IllegalStateException("Decryption failed", e);
        }
    }

    public record Encrypted(String ciphertextB64, String nonceB64) {}
}