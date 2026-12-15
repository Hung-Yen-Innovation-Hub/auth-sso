package dev.authsso.service;

import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

/** The apps a person is signed in to. Ending one revokes its refresh token (access tokens expire on their own, minutes later). */
@Service
public class SessionService {

  public record AppSession(String id, String appName, Instant signedInAt, Instant expiresAt) {}

  private final JdbcClient jdbc;

  public SessionService(JdbcClient jdbc) {
    this.jdbc = jdbc;
  }

  public List<AppSession> list(UUID userId) {
    return jdbc.sql(
            """
            SELECT a.id, c.client_name, a.access_token_issued_at, a.refresh_token_expires_at
            FROM oauth2_authorization a JOIN oauth2_registered_client c ON c.id = a.registered_client_id
            WHERE a.principal_name = ? AND a.access_token_value IS NOT NULL AND a.authorization_grant_type = 'authorization_code'
            ORDER BY a.access_token_issued_at DESC
            """)
        .param(userId.toString())
        .query((rs, i) -> new AppSession(rs.getString(1), rs.getString(2),
            rs.getTimestamp(3) == null ? null : rs.getTimestamp(3).toInstant(),
            rs.getTimestamp(4) == null ? null : rs.getTimestamp(4).toInstant()))
        .list();
  }

  public boolean revoke(UUID userId, String authorizationId) {
    return jdbc.sql("DELETE FROM oauth2_authorization WHERE id=? AND principal_name=?").param(authorizationId).param(userId.toString()).update() > 0;
  }

  public int revokeAll(UUID userId) {
    jdbc.sql("DELETE FROM oauth2_authorization_consent WHERE principal_name=?").param(userId.toString()).update();
    return jdbc.sql("DELETE FROM oauth2_authorization WHERE principal_name=?").param(userId.toString()).update();
  }

  /** Housekeeping: drop long-expired authorizations and used/expired email links. */
  @Scheduled(fixedDelay = 6 * 60 * 60 * 1000L, initialDelay = 60 * 1000L)
  public void cleanup() {
    jdbc.sql("DELETE FROM oauth2_authorization WHERE coalesce(refresh_token_expires_at, access_token_expires_at, authorization_code_expires_at) < now() - interval '1 day'").update();
    jdbc.sql("DELETE FROM account_token WHERE expires_at < now() - interval '7 days'").update();
  }

}
