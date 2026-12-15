package dev.authsso.web;

import dev.authsso.service.AccountMailService;
import dev.authsso.service.AccountTokenService;
import dev.authsso.service.AccountTokenService.Purpose;
import dev.authsso.service.AuditService;
import dev.authsso.service.PasswordPolicy;
import dev.authsso.service.SessionService;
import dev.authsso.service.UserService;
import java.util.Optional;
import java.util.UUID;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

/** Public pages reached from an email link: activate an invited account, forgot password, reset password. */
@Controller
public class AccountSetupController {

  private final AccountTokenService tokens;
  private final AccountMailService mail;
  private final UserService users;
  private final PasswordPolicy policy;
  private final SessionService sessions;
  private final AuditService audit;

  public AccountSetupController(AccountTokenService tokens, AccountMailService mail, UserService users, PasswordPolicy policy,
      SessionService sessions, AuditService audit) {
    this.tokens = tokens;
    this.mail = mail;
    this.users = users;
    this.policy = policy;
    this.sessions = sessions;
    this.audit = audit;
  }

  // ── activate (invitation) ───────────────────────────────────────────────────────────────────
  @GetMapping("/activate")
  public String activateForm(@RequestParam(required = false) String token, Model model) {
    return setPasswordForm(token, Purpose.ACTIVATE, model);
  }

  @PostMapping("/activate")
  public String activate(@RequestParam String token, @RequestParam String password, @RequestParam String confirm, Model model) {
    return setPassword(token, password, confirm, Purpose.ACTIVATE, model, "redirect:/login?activated");
  }

  // ── reset ───────────────────────────────────────────────────────────────────────────────────
  @GetMapping("/reset-password")
  public String resetForm(@RequestParam(required = false) String token, Model model) {
    return setPasswordForm(token, Purpose.RESET, model);
  }

  @PostMapping("/reset-password")
  public String reset(@RequestParam String token, @RequestParam String password, @RequestParam String confirm, Model model) {
    return setPassword(token, password, confirm, Purpose.RESET, model, "redirect:/login?reset");
  }

  private String setPasswordForm(String token, Purpose purpose, Model model) {
    Optional<UUID> id = tokens.peek(token, purpose);
    model.addAttribute("purpose", purpose.name());
    if (id.isEmpty()) {
      model.addAttribute("invalid", true);
    } else {
      model.addAttribute("token", token);
      users.findById(id.get()).ifPresent(u -> model.addAttribute("email", u.email()));
    }
    return "set-password";
  }

  private String setPassword(String token, String password, String confirm, Purpose purpose, Model model, String done) {
    Optional<UUID> peek = tokens.peek(token, purpose);
    model.addAttribute("purpose", purpose.name());
    if (peek.isEmpty()) {
      model.addAttribute("invalid", true);
      return "set-password";
    }
    var user = users.findById(peek.get()).orElseThrow();
    model.addAttribute("token", token);
    model.addAttribute("email", user.email());
    String problem = !password.equals(confirm) ? "The two passwords do not match." : policy.check(password, user.email()).orElse(null);
    if (problem != null) {
      model.addAttribute("problem", problem);
      return "set-password";
    }
    Optional<UUID> id = tokens.consume(token, purpose); // atomic: a second use of the link fails here
    if (id.isEmpty()) {
      model.addAttribute("invalid", true);
      return "set-password";
    }
    if (purpose == Purpose.ACTIVATE) {
      users.activate(id.get(), password);
      audit.record(user.email(), "ACCOUNT_ACTIVATED", id.get().toString(), null);
    } else {
      users.setPassword(id.get(), password);
      if (user.status().equals("INVITED")) users.activate(id.get(), password);
      sessions.revokeAll(id.get());
      audit.record(user.email(), "PASSWORD_RESET", id.get().toString(), "via email link");
    }
    return done;
  }

  // ── forgot password ─────────────────────────────────────────────────────────────────────────
  @GetMapping("/forgot-password")
  public String forgotForm(Model model) {
    model.addAttribute("mailEnabled", mail.isEnabled());
    return "forgot-password";
  }

  @PostMapping("/forgot-password")
  public String forgot(@RequestParam String email, Model model) {
    model.addAttribute("mailEnabled", mail.isEnabled());
    if (mail.isEnabled()) {
      users.findByEmail(email).filter(u -> u.active()).ifPresent(u -> {
        mail.reset(u);
        audit.record(null, "PASSWORD_RESET_REQUESTED", u.id().toString(), null);
      });
    }
    model.addAttribute("sent", true); // same answer whether or not the account exists
    return "forgot-password";
  }
}
