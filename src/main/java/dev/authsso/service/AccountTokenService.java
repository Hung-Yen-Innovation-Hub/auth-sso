package dev.authsso.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

/** One-time links sent by email. Only a SHA-256 of the token is stored, so a database copy cannot take over an account. */
@Service
public class AccountTokenService {

  public enum Purpose { ACTIVATE, RESET }

  private final JdbcClient jdbc;
  private final SecureRandom random = new SecureRandom();

  public AccountTokenService(JdbcClient jdbc) {
    this.jdbc = jdbc;
  }

  static String sha256(String s) {
    try {
      return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  /** Issues a new link token; any earlier one for the same account and purpose stops working. */
  public String issue(UUID userId, Purpose purpose, Duration ttl) {
    byte[] b = new byte[32];
    random.nextBytes(b);
    String raw = Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    jdbc.sql("DELETE FROM account_token WHERE user_id=? AND purpose=?").param(userId).param(purpose.name()).update();
    jdbc.sql("INSERT INTO account_token (token_hash, user_id, purpose, expires_at) VALUES (?,?,?, now() + make_interval(secs => ?))")
        .param(sha256(raw)).param(userId).param(purpose.name()).param((double) ttl.toSeconds()).update();
    return raw;
  }

  /** Checks a token without using it up (to show the form). */
  public Optional<UUID> peek(String raw, Purpose purpose) {
    if (raw == null || raw.isBlank()) return Optional.empty();
    return jdbc.sql("SELECT user_id FROM account_token WHERE token_hash=? AND purpose=? AND used_at IS NULL AND expires_at > now()")
        .param(sha256(raw)).param(purpose.name()).query(UUID.class).optional();
  }

  /** Uses the token up atomically: only one caller can succeed. */
  public Optional<UUID> consume(String raw, Purpose purpose) {
    if (raw == null || raw.isBlank()) return Optional.empty();
    return jdbc.sql("UPDATE account_token SET used_at=now() WHERE token_hash=? AND purpose=? AND used_at IS NULL AND expires_at > now() RETURNING user_id")
        .param(sha256(raw)).param(purpose.name()).query(UUID.class).optional();
  }
}
