package dev.authsso.service;

import dev.authsso.config.AuthProperties;
import java.security.SecureRandom;
import java.util.Base64;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

/**
 * Keeps the built-in "admin" account. It is created when missing; when AUTH_ADMIN_PASSWORD is set, that is always the
 * password (changing the setting and restarting changes it). Without it, one is generated on creation and logged once.
 */
@Component
@Order(1)
public class BootstrapRunner implements ApplicationRunner {

  private static final Logger log = LoggerFactory.getLogger(BootstrapRunner.class);
  private final UserService users;
  private final SessionService sessions;
  private final AuthProperties props;
  private final AuditService audit;

  public BootstrapRunner(UserService users, SessionService sessions, AuthProperties props, AuditService audit) {
    this.users = users;
    this.sessions = sessions;
    this.props = props;
    this.audit = audit;
  }

  @Override
  public void run(ApplicationArguments args) {
    String configured = props.bootstrapAdmin() == null ? null : props.bootstrapAdmin().password();
    boolean hasPassword = configured != null && !configured.isBlank();
    var existing = users.findByEmail(UserService.ADMIN_LOGIN);
    if (existing.isPresent()) {
      var id = existing.get().id();
      if (hasPassword && !users.passwordMatches(id, configured)) {
        users.setPassword(id, configured);
        sessions.revokeAll(id);
        audit.record("system", "PASSWORD_CHANGED", id.toString(), "admin password applied from configuration");
        log.info("Admin password updated from configuration");
      }
      return;
    }
    String password = configured;
    if (!hasPassword) {
      byte[] b = new byte[15];
      new SecureRandom().nextBytes(b);
      password = Base64.getUrlEncoder().withoutPadding().encodeToString(b) + "9";
    }
    var id = users.create(new UserService.NewUser(UserService.ADMIN_LOGIN, null, null, "Administrator", null, password, "ACTIVE", true));
    audit.record("system", "USER_CREATED", id.toString(), "built-in admin");
    if (hasPassword) {
      log.info("Built-in admin created");
    } else {
      log.warn("\n==================================================\n Admin created\n   username: admin\n   password: {}\n Set AUTH_ADMIN_PASSWORD to choose your own.\n==================================================", password);
    }
  }
}
