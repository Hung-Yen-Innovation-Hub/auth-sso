package dev.authsso.web;

import dev.authsso.model.UserAccount;
import dev.authsso.service.*;
import java.time.DateTimeException;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.UUID;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

/** "My account": profile, password, two-step verification and the apps I am signed in to. */
@Controller
@RequestMapping("/account")
public class AccountController {

  private final UserService users;
  private final MfaService mfa;
  private final SessionService sessions;
  private final PasswordPolicy policy;
  private final AuditService audit;
  private final IdentityService identities;

  public AccountController(UserService users, MfaService mfa, SessionService sessions, PasswordPolicy policy, AuditService audit, IdentityService identities) {
    this.identities = identities;
    this.users = users;
    this.mfa = mfa;
    this.sessions = sessions;
    this.policy = policy;
    this.audit = audit;
  }

  private UserAccount current(Authentication a) {
    return users.findById(UUID.fromString(a.getName())).orElseThrow();
  }

  @GetMapping
  public String home(Authentication a, Model model) {
    UserAccount u = current(a);
    model.addAttribute("user", u);
    model.addAttribute("mfaEnabled", mfa.isEnabled(u.id()));
    model.addAttribute("recoveryLeft", mfa.recoveryCodesLeft(u.id()));
    model.addAttribute("apps", sessions.list(u.id()));
    model.addAttribute("identities", identities.list(u.id()));
    return "account";
  }

  static LocalDate date(String s) {
    if (s == null || s.isBlank()) return null;
    try {
      return LocalDate.parse(s.trim());
    } catch (DateTimeException e) {
      throw new IllegalArgumentException("Birthdate must look like 1990-12-31 (year-month-day).");
    }
  }

  static String zone(String z) {
    if (z == null || z.isBlank()) return null;
    try {
      ZoneId.of(z.trim());
      return z.trim();
    } catch (DateTimeException e) {
      throw new IllegalArgumentException("Unknown time zone '" + z + "'. Use a name like Europe/Paris or Asia/Ho_Chi_Minh.");
    }
  }

  static String phone(String p) {
    if (p == null || p.isBlank()) return null;
    if (!p.trim().matches("\\+?[0-9 ()\\-]{6,24}")) throw new IllegalArgumentException("Phone number looks invalid.");
    return p.trim();
  }

  @PostMapping("/profile")
  public String profile(Authentication a, @RequestParam(required = false) String givenName, @RequestParam(required = false) String familyName,
      @RequestParam(required = false) String displayName, @RequestParam(required = false) String phone,
      @RequestParam(required = false) String birthdate, @RequestParam(required = false) String locale,
      @RequestParam(required = false) String zoneinfo, RedirectAttributes ra) {
    UserAccount u = current(a);
    users.updateProfile(u.id(), new UserService.ProfileUpdate(givenName, familyName, displayName, phone(phone), date(birthdate), locale, zone(zoneinfo)));
    audit.record(u.email(), "PROFILE_UPDATED", u.id().toString(), "self-service");
    ra.addFlashAttribute("ok", "Profile saved.");
    return "redirect:/account";
  }

  @PostMapping("/password")
  public String password(Authentication a, @RequestParam String current, @RequestParam String password, @RequestParam String confirm, RedirectAttributes ra) {
    UserAccount u = current(a);
    if (u.email().equals(UserService.ADMIN_LOGIN)) throw new IllegalArgumentException("The admin password is set in the server configuration (AUTH_ADMIN_PASSWORD).");
    if (!users.passwordMatches(u.id(), current)) throw new IllegalArgumentException("Your current password is not correct.");
    if (!password.equals(confirm)) throw new IllegalArgumentException("The two new passwords do not match.");
    policy.check(password, u.email()).ifPresent(m -> { throw new IllegalArgumentException(m); });
    users.setPassword(u.id(), password);
    sessions.revokeAll(u.id()); // every app asks for a fresh sign-in
    audit.record(u.email(), "PASSWORD_CHANGED", u.id().toString(), "self-service");
    ra.addFlashAttribute("ok", "Password changed. Apps will ask you to sign in again.");
    return "redirect:/account";
  }

  // ── two-step verification ───────────────────────────────────────────────────────────────────
  @GetMapping("/mfa/setup")
  public String mfaSetup(Authentication a, Model model) {
    UserAccount u = current(a);
    if (mfa.isEnabled(u.id())) return "redirect:/account";
    String secret = mfa.pendingSecret(u.id()).orElseGet(() -> mfa.beginSetup(u.id()));
    model.addAttribute("secret", secret);
    model.addAttribute("qr", QrCodes.svg(mfa.otpauthUri(u.email(), secret)));
    return "mfa-setup";
  }

  @PostMapping("/mfa/confirm")
  public String mfaConfirm(Authentication a, @RequestParam String code, Model model, RedirectAttributes ra) {
    UserAccount u = current(a);
    var codes = mfa.confirmSetup(u.id(), code);
    if (codes.isEmpty()) {
      ra.addFlashAttribute("error", "That code is not right. Check the 6 digits in your app and try again.");
      return "redirect:/account/mfa/setup";
    }
    audit.record(u.email(), "MFA_ENABLED", u.id().toString(), null);
    model.addAttribute("codes", codes.get());
    return "mfa-codes";
  }

  @PostMapping("/mfa/disable")
  public String mfaDisable(Authentication a, @RequestParam String password, RedirectAttributes ra) {
    UserAccount u = current(a);
    if (!users.passwordMatches(u.id(), password)) throw new IllegalArgumentException("Your password is not correct.");
    mfa.disable(u.id());
    audit.record(u.email(), "MFA_DISABLED", u.id().toString(), "self-service");
    ra.addFlashAttribute("ok", "Two-step verification is off.");
    return "redirect:/account";
  }

  @PostMapping("/sessions/{id}/revoke")
  public String revoke(Authentication a, @PathVariable String id, RedirectAttributes ra) {
    UserAccount u = current(a);
    if (sessions.revoke(u.id(), id)) {
      audit.record(u.email(), "SESSION_REVOKED", u.id().toString(), "self-service");
      ra.addFlashAttribute("ok", "That app was signed out. Its access ends within minutes.");
    }
    return "redirect:/account";
  }

}
