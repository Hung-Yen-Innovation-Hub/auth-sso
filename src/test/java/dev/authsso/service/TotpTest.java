package dev.authsso.service;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class TotpTest {

  // RFC 6238 appendix B: secret "12345678901234567890", SHA-1
  private static final byte[] RFC_KEY = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);

  @Test
  void matchesRfc6238Vectors() {
    assertEquals("94287082", Totp.code(RFC_KEY, 59 / 30, 8));
    assertEquals("07081804", Totp.code(RFC_KEY, 1111111109L / 30, 8));
    assertEquals("14050471", Totp.code(RFC_KEY, 1111111111L / 30, 8));
    assertEquals("89005924", Totp.code(RFC_KEY, 1234567890L / 30, 8));
  }

  @Test
  void base32RoundTrips() {
    String s = Totp.base32(RFC_KEY);
    assertEquals("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", s);
    assertArrayEquals(RFC_KEY, Totp.base32Decode(s));
    String random = Totp.newSecret();
    assertEquals(32, random.length());
    assertEquals(random, Totp.base32(Totp.base32Decode(random)));
  }

  @Test
  void acceptsCurrentCodeOnceAndRejectsReplayAndGarbage() {
    String secret = Totp.base32(RFC_KEY);
    long now = 1_700_000_000_000L;
    String code = Totp.code(RFC_KEY, Totp.stepAt(now), 6);
    long step = Totp.verify(secret, code, 0, now);
    assertEquals(Totp.stepAt(now), step);
    assertEquals(-1, Totp.verify(secret, code, step, now), "same code must not work twice");
    assertEquals(-1, Totp.verify(secret, "000000".equals(code) ? "111111" : "000000", 0, now));
    assertEquals(-1, Totp.verify(secret, "12345", 0, now));
    assertEquals(-1, Totp.verify(secret, "abcdef", 0, now));
    assertEquals(-1, Totp.verify(secret, null, 0, now));
  }

  @Test
  void toleratesOneStepOfClockDriftButNotMore() {
    String secret = Totp.base32(RFC_KEY);
    long now = 1_700_000_000_000L;
    assertNotEquals(-1, Totp.verify(secret, Totp.code(RFC_KEY, Totp.stepAt(now) - 1, 6), 0, now));
    assertNotEquals(-1, Totp.verify(secret, Totp.code(RFC_KEY, Totp.stepAt(now) + 1, 6), 0, now));
    assertEquals(-1, Totp.verify(secret, Totp.code(RFC_KEY, Totp.stepAt(now) - 3, 6), 0, now));
  }
}
