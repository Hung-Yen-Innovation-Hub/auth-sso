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

/** First start: when there are no users, create the first super admin so someone can sign in. */
@Component
@Order(1)
public class BootstrapRunner implements ApplicationRunner {

  private static final Logger log = LoggerFactory.getLogger(BootstrapRunner.class);
  private final UserService users;
  private final AuthProperties props;
  private final AuditService audit;

  public BootstrapRunner(UserService users, AuthProperties props, AuditService audit) {
    this.users = users;
    this.props = props;
    this.audit = audit;
  }

  @Override
  public void run(ApplicationArguments args) {
    if (users.count() > 0) return;
    String email = props.bootstrapAdmin() == null ? null : props.bootstrapAdmin().email();
    if (email == null || email.isBlank()) {
      log.warn("There are no users yet. Set AUTH_BOOTSTRAP_ADMIN_EMAIL (and optionally AUTH_BOOTSTRAP_ADMIN_PASSWORD) and restart to create the first admin.");
      return;
    }
    String password = props.bootstrapAdmin().password();
    boolean generated = password == null || password.isBlank();
    if (generated) {
      byte[] b = new byte[15];
      new SecureRandom().nextBytes(b);
      password = Base64.getUrlEncoder().withoutPadding().encodeToString(b) + "9";
    }
    var id = users.create(new UserService.NewUser(email, null, null, "Administrator", null, password, "ACTIVE", true));
    users.markEmailVerified(id);
    audit.record("system", "USER_CREATED", id.toString(), "bootstrap super admin " + email);
    if (generated) {
      log.warn("\n==================================================\n First admin created\n   email:    {}\n   password: {}\n Change it after signing in.\n==================================================", email, password);
    } else {
      log.info("First admin created: {}", email);
    }
  }
}
