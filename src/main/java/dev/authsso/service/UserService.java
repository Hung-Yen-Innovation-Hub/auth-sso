package dev.authsso.service;

import dev.authsso.config.AuthProperties;
import dev.authsso.model.Page;
import dev.authsso.model.UserAccount;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class UserService {

  /** The built-in administrator signs in with this name instead of an email; its password comes from config. */
  public static final String ADMIN_LOGIN = "admin";

  public static final Pattern EMAIL = Pattern.compile("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$");

  public record NewUser(
      String email, String givenName, String familyName, String displayName, String phone,
      String rawPassword, String status, boolean superAdmin) {}

  public record ProfileUpdate(
      String givenName, String familyName, String displayName, String phone,
      LocalDate birthdate, String locale, String zoneinfo) {}

  public record FailureResult(int attempts, boolean locked) {}

  private final JdbcClient jdbc;
  private final PasswordEncoder encoder;
  private final AuthProperties props;

  public UserService(JdbcClient jdbc, PasswordEncoder encoder, AuthProperties props) {
    this.jdbc = jdbc;
    this.encoder = encoder;
    this.props = props;
  }

  private static Instant inst(ResultSet rs, String col) throws SQLException {
    OffsetDateTime t = rs.getObject(col, OffsetDateTime.class);
    return t == null ? null : t.toInstant();
  }

  static final RowMapper<UserAccount> MAPPER =
      (rs, n) ->
          new UserAccount(
              rs.getObject("id", UUID.class),
              rs.getString("email"),
              rs.getBoolean("email_verified"),
              rs.getString("password_hash"),
              rs.getString("given_name"),
              rs.getString("family_name"),
              rs.getString("display_name"),
              rs.getString("phone"),
              rs.getBoolean("phone_verified"),
              rs.getObject("birthdate", LocalDate.class),
              rs.getString("locale"),
              rs.getString("zoneinfo"),
              rs.getString("picture_url"),
              rs.getString("status"),
              rs.getBoolean("is_super_admin"),
              inst(rs, "last_login_at"),
              inst(rs, "created_at"),
              inst(rs, "updated_at"),
              rs.getInt("failed_attempts"),
              inst(rs, "locked_until"));

  private static String blank(String s) {
    return s == null || s.isBlank() ? null : s.trim();
  }

  public Optional<UserAccount> findById(UUID id) {
    return jdbc.sql("SELECT * FROM app_user WHERE id = ?").param(id).query(MAPPER).optional();
  }

  public Optional<UserAccount> findByEmail(String email) {
    if (email == null) return Optional.empty();
    return jdbc.sql("SELECT * FROM app_user WHERE lower(email) = lower(?)").param(email.trim()).query(MAPPER).optional();
  }

  public boolean emailTaken(String email, UUID exceptId) {
    return findByEmail(email).filter(u -> !u.id().equals(exceptId)).isPresent();
  }

  public long count() {
    return jdbc.sql("SELECT count(*) FROM app_user").query(Long.class).single();
  }

  public Page<UserAccount> search(String q, int page, int size) {
    StringBuilder where = new StringBuilder();
    List<Object> p = new ArrayList<>();
    if (q != null && !q.isBlank()) {
      where.append(
          " WHERE lower(email) LIKE ? OR lower(coalesce(given_name,'') || ' ' || coalesce(family_name,'') || ' ' || coalesce(display_name,'')) LIKE ?");
      String like = "%" + q.trim().toLowerCase().replace("%", "\\%").replace("_", "\\_") + "%";
      p.add(like);
      p.add(like);
    }
    Long total = jdbc.sql("SELECT count(*) FROM app_user" + where).params(p).query(Long.class).single();
    List<Object> p2 = new ArrayList<>(p);
    p2.add(size);
    p2.add((long) page * size);
    List<UserAccount> items =
        jdbc.sql("SELECT * FROM app_user" + where + " ORDER BY lower(email) LIMIT ? OFFSET ?").params(p2).query(MAPPER).list();
    return new Page<>(items, total, page, size);
  }

  /** Creates the account. With no rawPassword the account gets an unusable password (an invitation sets the real one). */
  public UUID create(NewUser n) {
    String hash = encoder.encode(n.rawPassword() != null ? n.rawPassword() : UUID.randomUUID() + UUID.randomUUID().toString());
    return jdbc.sql(
            """
            INSERT INTO app_user (email, password_hash, given_name, family_name, display_name, phone, status, is_super_admin, email_verified)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id
            """)
        .param(n.email().trim())
        .param(hash)
        .param(blank(n.givenName()))
        .param(blank(n.familyName()))
        .param(blank(n.displayName()))
        .param(blank(n.phone()))
        .param(n.status())
        .param(n.superAdmin())
        .param(false)
        .query(UUID.class)
        .single();
  }

  public void updateProfile(UUID id, ProfileUpdate p) {
    jdbc.sql(
            """
            UPDATE app_user SET given_name=?, family_name=?, display_name=?, phone=?, birthdate=?, locale=?, zoneinfo=?, updated_at=now()
            WHERE id=?
            """)
        .param(blank(p.givenName()))
        .param(blank(p.familyName()))
        .param(blank(p.displayName()))
        .param(blank(p.phone()))
        .param(p.birthdate())
        .param(blank(p.locale()))
        .param(blank(p.zoneinfo()))
        .param(id)
        .update();
  }

  public void changeEmail(UUID id, String email) {
    jdbc.sql("UPDATE app_user SET email=?, email_verified=false, updated_at=now() WHERE id=?").param(email.trim()).param(id).update();
  }

  public void setStatus(UUID id, String status) {
    jdbc.sql("UPDATE app_user SET status=?, updated_at=now() WHERE id=?").param(status).param(id).update();
  }

  public void setSuperAdmin(UUID id, boolean value) {
    jdbc.sql("UPDATE app_user SET is_super_admin=?, updated_at=now() WHERE id=?").param(value).param(id).update();
  }

  public boolean passwordMatches(UUID id, String raw) {
    return findById(id).map(u -> encoder.matches(raw, u.passwordHash())).orElse(false);
  }

  /** Sets a new password and clears any lockout. */
  public void setPassword(UUID id, String raw) {
    jdbc.sql("UPDATE app_user SET password_hash=?, failed_attempts=0, locked_until=NULL, updated_at=now() WHERE id=?")
        .param(encoder.encode(raw))
        .param(id)
        .update();
  }

  /** Finishes an invitation: sets the password, activates the account and marks the email verified. */
  public void activate(UUID id, String raw) {
    jdbc.sql("UPDATE app_user SET password_hash=?, status='ACTIVE', email_verified=true, failed_attempts=0, locked_until=NULL, updated_at=now() WHERE id=?")
        .param(encoder.encode(raw))
        .param(id)
        .update();
  }

  public void markEmailVerified(UUID id) {
    jdbc.sql("UPDATE app_user SET email_verified=true WHERE id=?").param(id).update();
  }

  /** An external provider proved the person owns this email: the account is active and its email verified. */
  public void markVerifiedAndActive(UUID id) {
    jdbc.sql("UPDATE app_user SET status='ACTIVE', email_verified=true, updated_at=now() WHERE id=? AND status <> 'INACTIVE'").param(id).update();
  }

  public void setPictureIfEmpty(UUID id, String url) {
    if (url == null || url.isBlank() || url.length() > 500) return;
    jdbc.sql("UPDATE app_user SET picture_url=? WHERE id=? AND picture_url IS NULL").param(url).param(id).update();
  }

  public void unlock(UUID id) {
    jdbc.sql("UPDATE app_user SET failed_attempts=0, locked_until=NULL WHERE id=?").param(id).update();
  }

  public void recordLogin(UUID id) {
    jdbc.sql("UPDATE app_user SET last_login_at=now(), failed_attempts=0, locked_until=NULL WHERE id=?").param(id).update();
  }

  /** Counts a wrong password and locks the account after too many in a row. */
  public FailureResult registerFailure(UUID id) {
    int max = props.security().maxFailedAttempts();
    int mins = props.security().lockMinutes();
    String next = "CASE WHEN locked_until IS NOT NULL AND locked_until <= now() THEN 1 ELSE failed_attempts + 1 END";
    return jdbc.sql(
            "UPDATE app_user SET failed_attempts = " + next
                + ", locked_until = CASE WHEN (" + next + ") >= ? THEN now() + make_interval(mins => ?) ELSE NULL END"
                + " WHERE id = ? RETURNING failed_attempts, (locked_until IS NOT NULL AND locked_until > now()) AS locked")
        .param(max)
        .param(mins)
        .param(id)
        .query((rs, i) -> new FailureResult(rs.getInt(1), rs.getBoolean(2)))
        .single();
  }

  public void delete(UUID id) {
    jdbc.sql("DELETE FROM app_user WHERE id=?").param(id).update();
  }
}
