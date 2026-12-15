package dev.authsso.config;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.stereotype.Component;

/** AES-256-GCM for secrets at rest. The "aad" binds a value to its owner so it cannot be moved to another row. */
@Component
public class SecretCipher {

  private final SecretKey key;
  private final SecureRandom random = new SecureRandom();

  public SecretCipher(AuthProperties props) {
    String k = props.encryptionKey();
    if (k == null || k.isBlank()) {
      throw new IllegalStateException(
          "auth.encryption-key (env AUTH_ENCRYPTION_KEY) is required. Generate one with: openssl rand -base64 32");
    }
    byte[] raw;
    try {
      raw = Base64.getDecoder().decode(k.trim());
    } catch (IllegalArgumentException e) {
      throw new IllegalStateException("AUTH_ENCRYPTION_KEY is not valid base64");
    }
    if (raw.length != 32) {
      throw new IllegalStateException("AUTH_ENCRYPTION_KEY must decode to exactly 32 bytes (openssl rand -base64 32)");
    }
    this.key = new SecretKeySpec(raw, "AES");
  }

  public String encrypt(String plain, String aad) {
    try {
      byte[] iv = new byte[12];
      random.nextBytes(iv);
      Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
      c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
      c.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
      byte[] ct = c.doFinal(plain.getBytes(StandardCharsets.UTF_8));
      return Base64.getEncoder().encodeToString(ByteBuffer.allocate(iv.length + ct.length).put(iv).put(ct).array());
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("encryption failed", e);
    }
  }

  public String decrypt(String blob, String aad) {
    try {
      byte[] all = Base64.getDecoder().decode(blob);
      Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
      c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, all, 0, 12));
      c.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
      return new String(c.doFinal(all, 12, all.length - 12), StandardCharsets.UTF_8);
    } catch (GeneralSecurityException | IllegalArgumentException e) {
      throw new IllegalStateException("cannot decrypt value (was AUTH_ENCRYPTION_KEY changed?)", e);
    }
  }
}
