package dev.authsso.service;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

/** External identities (Google, ...) linked to accounts. */
@Service
public class IdentityService {

  public record Identity(String provider, String email, Instant linkedAt) {}

  private final JdbcClient jdbc;

  public IdentityService(JdbcClient jdbc) {
    this.jdbc = jdbc;
  }

  public Optional<UUID> findUserId(String provider, String sub) {
    return jdbc.sql("SELECT user_id FROM user_identity WHERE provider=? AND provider_sub=?").param(provider).param(sub).query(UUID.class).optional();
  }

  public void link(UUID userId, String provider, String sub, String email) {
    jdbc.sql("INSERT INTO user_identity (provider, provider_sub, user_id, email) VALUES (?,?,?,?)").param(provider).param(sub).param(userId).param(email).update();
  }

  public List<Identity> list(UUID userId) {
    return jdbc.sql("SELECT provider, email, created_at FROM user_identity WHERE user_id=? ORDER BY created_at")
        .param(userId)
        .query((rs, i) -> new Identity(rs.getString(1), rs.getString(2), rs.getObject(3, java.time.OffsetDateTime.class).toInstant()))
        .list();
  }
}
