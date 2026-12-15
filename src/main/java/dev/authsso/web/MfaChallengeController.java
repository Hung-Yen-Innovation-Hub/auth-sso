package dev.authsso.web;

import dev.authsso.security.LoginSuccessHandler;
import dev.authsso.security.PendingMfa;
import dev.authsso.service.AuditService;
import dev.authsso.service.MfaService;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.util.UUID;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
public class MfaChallengeController {

  private final MfaService mfa;
  private final LoginSuccessHandler success;
  private final AuditService audit;

  public MfaChallengeController(MfaService mfa, LoginSuccessHandler success, AuditService audit) {
    this.mfa = mfa;
    this.success = success;
    this.audit = audit;
  }

  private static PendingMfa pending(HttpSession s) {
    PendingMfa p = s == null ? null : (PendingMfa) s.getAttribute(PendingMfa.ATTR);
    if (p == null || p.expired()) {
      if (s != null) s.removeAttribute(PendingMfa.ATTR);
      return null;
    }
    return p;
  }

  @GetMapping("/mfa")
  public String form(HttpServletRequest req) {
    return pending(req.getSession(false)) == null ? "redirect:/login" : "mfa-challenge";
  }

  @PostMapping("/mfa")
  public String verify(@RequestParam String code, HttpServletRequest req, HttpServletResponse res, Model model) throws IOException, ServletException {
    HttpSession session = req.getSession(false);
    PendingMfa p = pending(session);
    if (p == null) return "redirect:/login";
    UUID id = UUID.fromString(p.authentication().getName());
    if (mfa.verifyLogin(id, code)) {
      session.removeAttribute(PendingMfa.ATTR);
      success.signIn(req, res, p.authentication());
      success.complete(req, res, p.authentication(), "password + MFA");
      return null; // the handler has redirected
    }
    audit.record(null, "MFA_FAILURE", id.toString(), "wrong code");
    if (p.fail() >= PendingMfa.MAX_ATTEMPTS) {
      session.removeAttribute(PendingMfa.ATTR);
      return "redirect:/login?error";
    }
    model.addAttribute("wrong", true);
    return "mfa-challenge";
  }
}
