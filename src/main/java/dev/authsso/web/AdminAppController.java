package dev.authsso.web;

import dev.authsso.config.AuthProperties;
import dev.authsso.model.UserAccount;
import dev.authsso.service.AuditService;
import dev.authsso.service.ClientService;
import dev.authsso.service.RoleService;
import dev.authsso.service.UserService;
import java.util.*;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

/** Register apps and define what roles and permissions each app has. No code change is needed to add an app. */
@Controller
@RequestMapping("/admin/apps")
public class AdminAppController {

  private final ClientService clients;
  private final RoleService roles;
  private final UserService users;
  private final AuditService audit;
  private final AuthProperties props;

  public AdminAppController(ClientService clients, RoleService roles, UserService users, AuditService audit, AuthProperties props) {
    this.clients = clients;
    this.roles = roles;
    this.users = users;
    this.audit = audit;
    this.props = props;
  }

  private String actor(Authentication a) {
    return users.findById(UUID.fromString(a.getName())).map(UserAccount::email).orElse(a.getName());
  }

  private ClientService.View app(String id) {
    return clients.find(id).orElseThrow(() -> new IllegalArgumentException("Unknown app."));
  }

  private static ClientService.Form form(ClientService.Type type, String name, String clientId, String redirectUris, String postLogoutRedirectUris,
      Set<String> scopes, String extraScopes, boolean requireConsent, boolean requirePkce, int accessTokenMinutes, int refreshTokenDays) {
    return new ClientService.Form(name, clientId, type, redirectUris, postLogoutRedirectUris, scopes == null ? Set.of() : scopes, extraScopes,
        requireConsent, requirePkce, accessTokenMinutes, refreshTokenDays);
  }

  @GetMapping
  public String list(Model model) {
    model.addAttribute("apps", clients.list());
    return "admin/apps";
  }

  @GetMapping("/new")
  public String newForm() {
    return "admin/app-new";
  }

  @PostMapping
  public String create(Authentication a, @RequestParam String name, @RequestParam(required = false) String clientId, @RequestParam ClientService.Type type,
      @RequestParam(required = false) String redirectUris, @RequestParam(required = false) String postLogoutRedirectUris,
      @RequestParam(required = false) Set<String> scopes, @RequestParam(required = false) String extraScopes,
      @RequestParam(defaultValue = "false") boolean requireConsent, @RequestParam(defaultValue = "false") boolean requirePkce,
      @RequestParam(defaultValue = "15") int accessTokenMinutes, @RequestParam(defaultValue = "30") int refreshTokenDays, RedirectAttributes ra) {
    var created = clients.create(form(type, name, clientId, redirectUris, postLogoutRedirectUris, scopes, extraScopes, requireConsent, requirePkce,
        accessTokenMinutes, refreshTokenDays));
    audit.record(actor(a), "APP_CREATED", name, type.name());
    if (created.plainSecret() != null) ra.addFlashAttribute("newSecret", created.plainSecret());
    ra.addFlashAttribute("ok", "App registered.");
    return "redirect:/admin/apps/" + created.id();
  }

  @GetMapping("/{id}")
  public String detail(@PathVariable String id, Model model) {
    var app = app(id);
    String issuer = props.issuerUri().replaceAll("/$", "");
    model.addAttribute("app", app);
    model.addAttribute("issuer", issuer);
    model.addAttribute("standardScopes", ClientService.STANDARD_SCOPES);
    var extra = new ArrayList<>(app.scopes());
    extra.removeAll(ClientService.STANDARD_SCOPES);
    model.addAttribute("extraScopes", String.join(" ", extra));
    model.addAttribute("permissions", roles.permissions(id));
    model.addAttribute("roles", roles.roles(id));
    model.addAttribute("rolePermissions", roles.rolePermissions(id));
    model.addAttribute("memberCounts", roles.memberCounts(id));
    return "admin/app-detail";
  }

  @PostMapping("/{id}")
  public String update(Authentication a, @PathVariable String id, @RequestParam String name, @RequestParam(required = false) String redirectUris,
      @RequestParam(required = false) String postLogoutRedirectUris, @RequestParam(required = false) Set<String> scopes,
      @RequestParam(required = false) String extraScopes, @RequestParam(defaultValue = "false") boolean requireConsent,
      @RequestParam(defaultValue = "false") boolean requirePkce, @RequestParam(defaultValue = "15") int accessTokenMinutes,
      @RequestParam(defaultValue = "30") int refreshTokenDays, RedirectAttributes ra) {
    var app = app(id);
    clients.update(id, form(app.type(), name, app.clientId(), redirectUris, postLogoutRedirectUris, scopes, extraScopes, requireConsent, requirePkce,
        accessTokenMinutes, refreshTokenDays));
    audit.record(actor(a), "APP_UPDATED", app.clientId(), null);
    ra.addFlashAttribute("ok", "Saved.");
    return "redirect:/admin/apps/" + id;
  }

  @PostMapping("/{id}/rotate-secret")
  public String rotate(Authentication a, @PathVariable String id, RedirectAttributes ra) {
    var app = app(id);
    ra.addFlashAttribute("newSecret", clients.rotateSecret(id));
    audit.record(actor(a), "APP_SECRET_ROTATED", app.clientId(), null);
    ra.addFlashAttribute("ok", "New secret created. The old one no longer works.");
    return "redirect:/admin/apps/" + id;
  }

  @PostMapping("/{id}/delete")
  public String delete(Authentication a, @PathVariable String id, @RequestParam String confirm, RedirectAttributes ra) {
    var app = app(id);
    if (!confirm.equals(app.clientId())) throw new IllegalArgumentException("Type the client ID to confirm deletion.");
    clients.delete(id);
    audit.record(actor(a), "APP_DELETED", app.clientId(), app.name());
    ra.addFlashAttribute("ok", "Deleted " + app.name() + ", with its roles, permissions and sign-ins.");
    return "redirect:/admin/apps";
  }

  // ── permissions & roles ─────────────────────────────────────────────────────────────────────
  @PostMapping("/{id}/permissions")
  public String addPermission(Authentication a, @PathVariable String id, @RequestParam String name, @RequestParam(required = false) String description,
      RedirectAttributes ra) {
    var app = app(id);
    roles.addPermission(id, name, description);
    audit.record(actor(a), "PERMISSION_ADDED", app.clientId(), name.trim());
    ra.addFlashAttribute("ok", "Permission added.");
    return "redirect:/admin/apps/" + id + "#permissions";
  }

  @PostMapping("/{id}/permissions/{pid}/delete")
  public String deletePermission(Authentication a, @PathVariable String id, @PathVariable UUID pid, RedirectAttributes ra) {
    var app = app(id);
    roles.deletePermission(id, pid);
    audit.record(actor(a), "PERMISSION_DELETED", app.clientId(), pid.toString());
    ra.addFlashAttribute("ok", "Permission deleted (and removed from every role).");
    return "redirect:/admin/apps/" + id + "#permissions";
  }

  @PostMapping("/{id}/roles")
  public String addRole(Authentication a, @PathVariable String id, @RequestParam String name, @RequestParam(required = false) String description,
      @RequestParam(defaultValue = "false") boolean isDefault, RedirectAttributes ra) {
    var app = app(id);
    roles.addRole(id, name, description, isDefault);
    audit.record(actor(a), "ROLE_ADDED", app.clientId(), name.trim());
    ra.addFlashAttribute("ok", "Role added. Tick its permissions below.");
    return "redirect:/admin/apps/" + id + "#roles";
  }

  @PostMapping("/{id}/roles/{rid}")
  public String updateRole(Authentication a, @PathVariable String id, @PathVariable UUID rid, @RequestParam(required = false) String description,
      @RequestParam(defaultValue = "false") boolean isDefault, @RequestParam(required = false) List<UUID> permissionIds, RedirectAttributes ra) {
    var app = app(id);
    roles.updateRole(id, rid, description, isDefault, permissionIds);
    audit.record(actor(a), "ROLE_UPDATED", app.clientId(), rid.toString());
    ra.addFlashAttribute("ok", "Role saved.");
    return "redirect:/admin/apps/" + id + "#roles";
  }

  @PostMapping("/{id}/roles/{rid}/delete")
  public String deleteRole(Authentication a, @PathVariable String id, @PathVariable UUID rid, RedirectAttributes ra) {
    var app = app(id);
    roles.deleteRole(id, rid);
    audit.record(actor(a), "ROLE_DELETED", app.clientId(), rid.toString());
    ra.addFlashAttribute("ok", "Role deleted.");
    return "redirect:/admin/apps/" + id + "#roles";
  }
}
