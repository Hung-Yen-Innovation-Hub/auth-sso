package dev.authsso.service;

import static org.junit.jupiter.api.Assertions.*;

import dev.authsso.config.AuthProperties;
import dev.authsso.config.SecretCipher;
import java.util.Base64;
import org.junit.jupiter.api.Test;

class SecretCipherTest {
  private static SecretCipher cipher(byte fill) {
    byte[] k = new byte[32];
    java.util.Arrays.fill(k, fill);
    return new SecretCipher(new AuthProperties(null, null, Base64.getEncoder().encodeToString(k), null, null, null, null, null));
  }

  @Test
  void roundTripsAndBindsToOwner() {
    SecretCipher c = cipher((byte) 1);
    String enc = c.encrypt("JBSWY3DPEHPK3PXP", "mfa:user-1");
    assertNotEquals("JBSWY3DPEHPK3PXP", enc);
    assertEquals("JBSWY3DPEHPK3PXP", c.decrypt(enc, "mfa:user-1"));
    assertThrows(IllegalStateException.class, () -> c.decrypt(enc, "mfa:user-2"), "another owner's id must not decrypt it");
    assertThrows(IllegalStateException.class, () -> cipher((byte) 2).decrypt(enc, "mfa:user-1"), "another key must not decrypt it");
    assertNotEquals(c.encrypt("x", "a"), c.encrypt("x", "a"), "random IV per encryption");
  }

  @Test
  void refusesMissingOrWrongSizedKey() {
    assertThrows(IllegalStateException.class, () -> new SecretCipher(new AuthProperties(null, null, "", null, null, null, null, null)));
    assertThrows(IllegalStateException.class, () -> new SecretCipher(new AuthProperties(null, null, Base64.getEncoder().encodeToString(new byte[16]), null, null, null, null, null)));
  }
}
