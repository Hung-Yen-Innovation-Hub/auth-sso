package dev.authsso.service;

import dev.authsso.model.AppRole;
import dev.authsso.config.AuthProperties;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

/** Dev profile only: a demo app with roles/permissions and two demo users, to try SSO right away at /dev/tester. */
@Component
@Profile("dev")
@Order(2)
public class DevDataSeeder implements ApplicationRunner {

  private static final Logger log = LoggerFactory.getLogger(DevDataSeeder.class);
  static final String DEMO_PASSWORD = "Passw0rd!demo";

  private final ClientService clients;
  private final RoleService roles;
  private final UserService users;
  private final AuthProperties props;

  public DevDataSeeder(ClientService clients, RoleService roles, UserService users, AuthProperties props) {
    this.props = props;
    this.clients = clients;
    this.roles = roles;
    this.users = users;
  }

  @Override
  public void run(ApplicationArguments args) {
    if (clients.findByClientId("demo-spa").isPresent()) return;
    String tester = props.issuerUri().replaceAll("/$", "") + "/dev/tester";
    var created = clients.create(new ClientService.Form("Demo SPA", "demo-spa", ClientService.Type.SPA, tester, tester,
        Set.of("profile", "email", "phone", "offline_access"), "", false, true, 15, 30));
    String ref = created.id();
    for (String p : List.of("article:read", "article:write", "article:delete", "user:manage")) roles.addPermission(ref, p, null);
    roles.addRole(ref, "viewer", "Can read articles", true);
    roles.addRole(ref, "editor", "Can read and write articles", false);
    roles.addRole(ref, "admin", "Everything", false);
    var perms = roles.permissions(ref);
    var rs = roles.roles(ref);
    for (AppRole r : rs) {
      var ids = perms.stream().filter(p -> switch (r.name()) {
        case "viewer" -> p.name().equals("article:read");
        case "editor" -> p.name().startsWith("article:") && !p.name().equals("article:delete");
        default -> true;
      }).map(p -> p.id()).toList();
      roles.updateRole(ref, r.id(), r.description(), r.isDefault(), ids);
    }
    UUID alice = users.create(new UserService.NewUser("alice@example.com", "Alice", "Editor", null, "+84900000001", DEMO_PASSWORD, "ACTIVE", false));
    UUID bob = users.create(new UserService.NewUser("bob@example.com", "Bob", "Viewer", null, null, DEMO_PASSWORD, "ACTIVE", false));
    users.markEmailVerified(alice);
    users.markEmailVerified(bob);
    rs.stream().filter(r -> r.name().equals("editor")).findFirst().ifPresent(r -> roles.assign(alice, r.id()));
    users.findByEmail(UserService.ADMIN_LOGIN).ifPresent(a ->
        rs.stream().filter(r -> r.name().equals("admin")).findFirst().ifPresent(r -> roles.assign(a.id(), r.id())));
    log.info("Dev data ready: app 'demo-spa' (try it at {}/dev/tester), users alice@example.com / bob@example.com, password {}", props.issuerUri(), DEMO_PASSWORD);
  }
}
