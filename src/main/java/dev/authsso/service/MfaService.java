package dev.authsso.service;

import dev.authsso.config.AuthProperties;
import dev.authsso.config.SecretCipher;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Two-step verification with an authenticator app, plus one-time recovery codes for a lost phone. */
@Service
public class MfaService {

  private static final String CODE_CHARS = "abcdefghjkmnpqrstuvwxyz23456789";
  private final JdbcClient jdbc;
  private final SecretCipher cipher;
  private final AuthProperties props;
  private final SecureRandom random = new SecureRandom();

  public MfaService(JdbcClient jdbc, SecretCipher cipher, AuthProperties props) {
    this.jdbc = jdbc;
    this.cipher = cipher;
    this.props = props;
  }

  public boolean isEnabled(UUID userId) {
    return jdbc.sql("SELECT enabled FROM user_mfa WHERE user_id=?").param(userId).query(Boolean.class).optional().orElse(false);
  }

  /** Starts (or restarts) setup: stores a fresh secret, not yet active. Returns the base32 secret to show once. */
  public String beginSetup(UUID userId) {
    String secret = Totp.newSecret();
    jdbc.sql(
            """
            INSERT INTO user_mfa (user_id, secret_enc, enabled, last_used_step) VALUES (?, ?, false, 0)
            ON CONFLICT (user_id) DO UPDATE SET secret_enc = EXCLUDED.secret_enc, enabled = false, confirmed_at = NULL, last_used_step = 0
            WHERE user_mfa.enabled = false
            """)
        .param(userId).param(cipher.encrypt(secret, aad(userId))).update();
    return secret;
  }

  /** The secret of a setup that is not confirmed yet (so a page reload shows the same QR code). */
  public Optional<String> pendingSecret(UUID userId) {
    return jdbc.sql("SELECT secret_enc FROM user_mfa WHERE user_id=? AND enabled=false").param(userId).query(String.class).optional()
        .map(e -> cipher.decrypt(e, aad(userId)));
  }

  public String otpauthUri(String email, String secret) {
    String issuer = props.mfa().issuer();
    return "otpauth://totp/" + enc(issuer) + ":" + enc(email) + "?secret=" + secret + "&issuer=" + enc(issuer) + "&algorithm=SHA1&digits=6&period=30";
  }

  private static String enc(String s) {
    return URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20");
  }

  /** Confirms setup with a first code. Returns the recovery codes (shown once) or empty when the code was wrong. */
  @Transactional
  public Optional<List<String>> confirmSetup(UUID userId, String code) {
    Optional<String> secret = pendingSecret(userId);
    if (secret.isEmpty()) return Optional.empty();
    long step = Totp.verify(secret.get(), code, 0, System.currentTimeMillis());
    if (step < 0) return Optional.empty();
    jdbc.sql("UPDATE user_mfa SET enabled=true, confirmed_at=now(), last_used_step=? WHERE user_id=?").param(step).param(userId).update();
    return Optional.of(newRecoveryCodes(userId));
  }

  private List<String> newRecoveryCodes(UUID userId) {
    jdbc.sql("DELETE FROM user_mfa_recovery WHERE user_id=?").param(userId).update();
    List<String> codes = new ArrayList<>();
    for (int i = 0; i < 8; i++) {
      StringBuilder sb = new StringBuilder();
      for (int j = 0; j < 10; j++) {
        if (j == 5) sb.append('-');
        sb.append(CODE_CHARS.charAt(random.nextInt(CODE_CHARS.length())));
      }
      codes.add(sb.toString());
      jdbc.sql("INSERT INTO user_mfa_recovery (user_id, code_hash) VALUES (?,?)").param(userId).param(AccountTokenService.sha256(normalize(sb.toString()))).update();
    }
    return codes;
  }

  private static String normalize(String c) {
    return c.toLowerCase().replaceAll("[\\s-]", "");
  }

  /** Checks a sign-in code: an authenticator code (once only) or a recovery code (used up). */
  @Transactional
  public boolean verifyLogin(UUID userId, String submitted) {
    if (submitted == null || submitted.isBlank()) return false;
    var row = jdbc.sql("SELECT secret_enc, last_used_step FROM user_mfa WHERE user_id=? AND enabled=true").param(userId)
        .query((rs, i) -> new Object[] {rs.getString(1), rs.getLong(2)}).optional();
    if (row.isEmpty()) return false;
    String clean = submitted.replaceAll("\\s", "");
    if (clean.matches("\\d{6}")) {
      long step = Totp.verify(cipher.decrypt((String) row.get()[0], aad(userId)), clean, (Long) row.get()[1], System.currentTimeMillis());
      if (step < 0) return false;
      // compare-and-set: two parallel requests with the same code cannot both pass
      return jdbc.sql("UPDATE user_mfa SET last_used_step=? WHERE user_id=? AND last_used_step < ?").param(step).param(userId).param(step).update() == 1;
    }
    return jdbc.sql("UPDATE user_mfa_recovery SET used_at=now() WHERE user_id=? AND code_hash=? AND used_at IS NULL")
        .param(userId).param(AccountTokenService.sha256(normalize(clean))).update() == 1;
  }

  public int recoveryCodesLeft(UUID userId) {
    return jdbc.sql("SELECT count(*) FROM user_mfa_recovery WHERE user_id=? AND used_at IS NULL").param(userId).query(Integer.class).single();
  }

  /** Turns it off and forgets the secret and recovery codes. */
  @Transactional
  public void disable(UUID userId) {
    jdbc.sql("DELETE FROM user_mfa_recovery WHERE user_id=?").param(userId).update();
    jdbc.sql("DELETE FROM user_mfa WHERE user_id=?").param(userId).update();
  }

  private static String aad(UUID id) {
    return "mfa:" + id;
  }
}
