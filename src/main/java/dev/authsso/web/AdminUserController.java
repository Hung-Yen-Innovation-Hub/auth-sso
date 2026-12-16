package dev.authsso.web;

import dev.authsso.model.AppRole;
import dev.authsso.model.UserAccount;
import dev.authsso.service.*;
import java.util.*;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
@RequestMapping("/admin/users")
public class AdminUserController {

  public record AppAccess(ClientService.View app, List<AppRole> roles) {}

  private final UserService users;
  private final ClientService clients;
  private final RoleService roles;
  private final MfaService mfa;
  private final SessionService sessions;
  private final AccountMailService mail;
  private final PasswordPolicy policy;
  private final AuditService audit;
  private final IdentityService identities;

  public AdminUserController(UserService users, ClientService clients, RoleService roles, MfaService mfa, SessionService sessions,
      AccountMailService mail, PasswordPolicy policy, AuditService audit, IdentityService identities) {
    this.identities = identities;
    this.users = users;
    this.clients = clients;
    this.roles = roles;
    this.mfa = mfa;
    this.sessions = sessions;
    this.mail = mail;
    this.policy = policy;
    this.audit = audit;
  }

  private UserAccount me(Authentication a) {
    return users.findById(UUID.fromString(a.getName())).orElseThrow();
  }

  private UserAccount target(UUID id) {
    return users.findById(id).orElseThrow(() -> new IllegalArgumentException("Unknown user."));
  }

  private void notSelf(Authentication a, UUID id, String what) {
    if (a.getName().equals(id.toString())) throw new IllegalArgumentException("You cannot " + what + " your own account.");
  }

  @GetMapping
  public String list(@RequestParam(required = false) String q, @RequestParam(defaultValue = "0") int page, Model model) {
    model.addAttribute("q", q);
    model.addAttribute("result", users.search(q, Math.max(0, page), 20));
    return "admin/users";
  }

  @GetMapping("/new")
  public String newForm(Model model) {
    model.addAttribute("mailEnabled", mail.isEnabled());
    return "admin/user-new";
  }

  @PostMapping
  public String create(Authentication a, @RequestParam String email, @RequestParam(required = false) String givenName,
      @RequestParam(required = false) String familyName, @RequestParam(required = false) String displayName,
      @RequestParam(required = false) String phone, @RequestParam(defaultValue = "INVITE") String mode,
      @RequestParam(required = false) String password, @RequestParam(defaultValue = "false") boolean superAdmin, RedirectAttributes ra) {
    String em = email == null ? "" : email.trim();
    if (!UserService.EMAIL.matcher(em).matches()) throw new IllegalArgumentException("Enter a valid email address.");
    if (users.emailTaken(em, null)) throw new IllegalArgumentException("An account with this email already exists.");
    boolean invite = !"PASSWORD".equals(mode);
    if (!invite) policy.check(password, em).ifPresent(m -> { throw new IllegalArgumentException(m); });
    UUID id = users.create(new UserService.NewUser(em, givenName, familyName, displayName, AccountController.phone(phone),
        invite ? null : password, invite ? "INVITED" : "ACTIVE", superAdmin));
    audit.record(me(a).email(), "USER_CREATED", id.toString(), em + (invite ? " (invited)" : " (password set by admin)"));
    if (invite) {
      var d = mail.invite(target(id));
      if (d.emailed()) ra.addFlashAttribute("ok", "Invitation sent to " + em + ".");
      else ra.addFlashAttribute("link", d.link()).addFlashAttribute("ok", "User created. Email is not available, so share this activation link with " + em + ":");
    } else {
      ra.addFlashAttribute("ok", "User created and active.");
    }
    return "redirect:/admin/users/" + id;
  }

  @GetMapping("/{id}")
  public String detail(Authentication a, @PathVariable UUID id, Model model) {
    UserAccount u = target(id);
    Set<UUID> mine = roles.userRoleIds(id);
    List<AppAccess> access = new ArrayList<>();
    for (var app : clients.list()) {
      if (app.type() == ClientService.Type.M2M) continue;
      access.add(new AppAccess(app, roles.roles(app.id())));
    }
    model.addAttribute("user", u);
    model.addAttribute("self", a.getName().equals(id.toString()));
    model.addAttribute("access", access);
    model.addAttribute("assigned", mine);
    model.addAttribute("mfaEnabled", mfa.isEnabled(id));
    model.addAttribute("apps", sessions.list(id));
    model.addAttribute("identities", identities.list(id));
    model.addAttribute("recent", audit.recentFor(id.toString(), 10));
    model.addAttribute("mailEnabled", mail.isEnabled());
    return "admin/user-detail";
  }

  @PostMapping("/{id}/profile")
  public String profile(Authentication a, @PathVariable UUID id, @RequestParam String email, @RequestParam(required = false) String givenName,
      @RequestParam(required = false) String familyName, @RequestParam(required = false) String displayName,
      @RequestParam(required = false) String phone, @RequestParam(required = false) String birthdate,
      @RequestParam(required = false) String locale, @RequestParam(required = false) String zoneinfo, RedirectAttributes ra) {
    UserAccount u = target(id);
    String em = email.trim();
    boolean builtIn = u.email().equals(UserService.ADMIN_LOGIN);
    if (builtIn && !em.equals(u.email())) throw new IllegalArgumentException("The built-in admin username cannot be changed.");
    if (!builtIn && !UserService.EMAIL.matcher(em).matches()) throw new IllegalArgumentException("Enter a valid email address.");
    if (users.emailTaken(em, id)) throw new IllegalArgumentException("Another account already uses this email.");
    users.updateProfile(id, new UserService.ProfileUpdate(givenName, familyName, displayName, AccountController.phone(phone),
        AccountController.date(birthdate), locale, AccountController.zone(zoneinfo)));
    if (!em.equalsIgnoreCase(u.email())) {
      users.changeEmail(id, em);
      audit.record(me(a).email(), "EMAIL_CHANGED", id.toString(), u.email() + " -> " + em);
    }
    audit.record(me(a).email(), "USER_UPDATED", id.toString(), "profile");
    ra.addFlashAttribute("ok", "Saved.");
    return "redirect:/admin/users/" + id;
  }

  @PostMapping("/{id}/status")
  public String status(Authentication a, @PathVariable UUID id, @RequestParam String value, RedirectAttributes ra) {
    if (!value.equals("ACTIVE") && !value.equals("INACTIVE")) throw new IllegalArgumentException("Bad status.");
    notSelf(a, id, "deactivate");
    UserAccount u = target(id);
    if (u.status().equals("INVITED") && value.equals("ACTIVE")) throw new IllegalArgumentException("This person has not activated the account yet.");
    users.setStatus(id, value);
    if (value.equals("INACTIVE")) sessions.revokeAll(id);
    audit.record(me(a).email(), "STATUS_CHANGED", id.toString(), value);
    ra.addFlashAttribute("ok", value.equals("ACTIVE") ? "Account activated." : "Account deactivated and signed out of every app.");
    return "redirect:/admin/users/" + id;
  }

  @PostMapping("/{id}/super-admin")
  public String superAdmin(Authentication a, @PathVariable UUID id, @RequestParam boolean value, RedirectAttributes ra) {
    notSelf(a, id, "change the admin right of");
    target(id);
    users.setSuperAdmin(id, value);
    audit.record(me(a).email(), "SUPER_ADMIN_CHANGED", id.toString(), String.valueOf(value));
    ra.addFlashAttribute("ok", value ? "Now an administrator of this service." : "No longer an administrator.");
    return "redirect:/admin/users/" + id;
  }

  @PostMapping("/{id}/roles")
  public String setRoles(Authentication a, @PathVariable UUID id, @RequestParam(required = false) List<UUID> roleIds, RedirectAttributes ra) {
    target(id);
    Set<UUID> before = roles.userRoleIds(id);
    roles.setUserRoles(id, roleIds);
    Set<UUID> after = roles.userRoleIds(id);
    audit.record(me(a).email(), "ROLES_CHANGED", id.toString(), "assigned " + before.size() + " -> " + after.size() + " roles");
    ra.addFlashAttribute("ok", "Access saved. It reaches apps in their next token (at most one access-token lifetime).");
    return "redirect:/admin/users/" + id;
  }

  @PostMapping("/{id}/mfa-reset")
  public String mfaReset(Authentication a, @PathVariable UUID id, RedirectAttributes ra) {
    target(id);
    mfa.disable(id);
    audit.record(me(a).email(), "MFA_RESET", id.toString(), "by admin");
    ra.addFlashAttribute("ok", "Two-step verification removed. They can set it up again.");
    return "redirect:/admin/users/" + id;
  }

  @PostMapping("/{id}/unlock")
  public String unlock(Authentication a, @PathVariable UUID id, RedirectAttributes ra) {
    target(id);
    users.unlock(id);
    audit.record(me(a).email(), "ACCOUNT_UNLOCKED", id.toString(), null);
    ra.addFlashAttribute("ok", "Account unlocked.");
    return "redirect:/admin/users/" + id;
  }

  @PostMapping("/{id}/revoke-sessions")
  public String revokeSessions(Authentication a, @PathVariable UUID id, RedirectAttributes ra) {
    target(id);
    int n = sessions.revokeAll(id);
    audit.record(me(a).email(), "SESSIONS_REVOKED", id.toString(), n + " app sessions");
    ra.addFlashAttribute("ok", "Signed out of " + n + " app session(s).");
    return "redirect:/admin/users/" + id;
  }

  @PostMapping("/{id}/send-reset")
  public String sendReset(Authentication a, @PathVariable UUID id, RedirectAttributes ra) {
    UserAccount u = target(id);
    if (!u.active()) throw new IllegalArgumentException("Only active accounts can be reset. Resend the invitation instead.");
    var d = mail.reset(u);
    audit.record(me(a).email(), "PASSWORD_RESET_SENT", id.toString(), d.emailed() ? "emailed" : "link shown to admin");
    if (d.emailed()) ra.addFlashAttribute("ok", "Reset email sent to " + u.email() + ".");
    else ra.addFlashAttribute("link", d.link()).addFlashAttribute("ok", "Email is not available. Share this reset link:");
    return "redirect:/admin/users/" + id;
  }

  @PostMapping("/{id}/resend-invite")
  public String resendInvite(Authentication a, @PathVariable UUID id, RedirectAttributes ra) {
    UserAccount u = target(id);
    if (!u.status().equals("INVITED")) throw new IllegalArgumentException("This account is already activated.");
    var d = mail.invite(u);
    audit.record(me(a).email(), "INVITATION_SENT", id.toString(), d.emailed() ? "emailed" : "link shown to admin");
    if (d.emailed()) ra.addFlashAttribute("ok", "Invitation sent again.");
    else ra.addFlashAttribute("link", d.link()).addFlashAttribute("ok", "Email is not available. Share this activation link:");
    return "redirect:/admin/users/" + id;
  }

  @PostMapping("/{id}/delete")
  public String delete(Authentication a, @PathVariable UUID id, RedirectAttributes ra) {
    notSelf(a, id, "delete");
    UserAccount u = target(id);
    sessions.revokeAll(id);
    users.delete(id);
    audit.record(me(a).email(), "USER_DELETED", id.toString(), u.email());
    ra.addFlashAttribute("ok", "Deleted " + u.email() + ".");
    return "redirect:/admin/users";
  }
}
