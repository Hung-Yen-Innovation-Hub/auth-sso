package dev.authsso.service;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** RFC 6238 time-based one-time passwords (HMAC-SHA1, 6 digits, 30 s) - what Google/Microsoft Authenticator use. */
public final class Totp {

  private static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  private static final SecureRandom RANDOM = new SecureRandom();
  public static final int PERIOD_SECONDS = 30;

  private Totp() {}

  public static String newSecret() {
    byte[] b = new byte[20];
    RANDOM.nextBytes(b);
    return base32(b);
  }

  public static String base32(byte[] data) {
    StringBuilder sb = new StringBuilder();
    int buffer = 0, bits = 0;
    for (byte x : data) {
      buffer = (buffer << 8) | (x & 0xff);
      bits += 8;
      while (bits >= 5) {
        sb.append(ALPHABET.charAt((buffer >> (bits - 5)) & 31));
        bits -= 5;
      }
    }
    if (bits > 0) sb.append(ALPHABET.charAt((buffer << (5 - bits)) & 31));
    return sb.toString();
  }

  public static byte[] base32Decode(String s) {
    String in = s.replace("=", "").replace(" ", "").toUpperCase();
    ByteBuffer out = ByteBuffer.allocate(in.length() * 5 / 8 + 1);
    int buffer = 0, bits = 0;
    for (char c : in.toCharArray()) {
      int v = ALPHABET.indexOf(c);
      if (v < 0) throw new IllegalArgumentException("bad base32");
      buffer = (buffer << 5) | v;
      bits += 5;
      if (bits >= 8) {
        out.put((byte) ((buffer >> (bits - 8)) & 0xff));
        bits -= 8;
      }
    }
    byte[] r = new byte[out.position()];
    out.flip();
    out.get(r);
    return r;
  }

  public static String code(byte[] key, long step, int digits) {
    try {
      Mac mac = Mac.getInstance("HmacSHA1");
      mac.init(new SecretKeySpec(key, "HmacSHA1"));
      byte[] h = mac.doFinal(ByteBuffer.allocate(8).putLong(step).array());
      int off = h[h.length - 1] & 0x0f;
      int bin = ((h[off] & 0x7f) << 24) | ((h[off + 1] & 0xff) << 16) | ((h[off + 2] & 0xff) << 8) | (h[off + 3] & 0xff);
      int mod = 1;
      for (int i = 0; i < digits; i++) mod *= 10;
      return String.format("%0" + digits + "d", bin % mod);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  public static long stepAt(long epochMillis) {
    return epochMillis / 1000 / PERIOD_SECONDS;
  }

  /** The matching time step (accepting one step either side for clock drift), or -1. A step at or below lastUsedStep is refused so a code works once. */
  public static long verify(String base32Secret, String submitted, long lastUsedStep, long nowMillis) {
    if (submitted == null) return -1;
    String c = submitted.replaceAll("\\s", "");
    if (!c.matches("\\d{6}")) return -1;
    byte[] key = base32Decode(base32Secret);
    long now = stepAt(nowMillis);
    for (long s = now - 1; s <= now + 1; s++) {
      if (s > lastUsedStep && MessageDigest.isEqual(code(key, s, 6).getBytes(), c.getBytes())) return s;
    }
    return -1;
  }
}
