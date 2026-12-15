package dev.authsso.security;

import dev.authsso.service.AuditService;
import dev.authsso.service.MfaService;
import dev.authsso.service.UserService;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.UUID;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.stereotype.Component;

/** After the password: either finish the sign-in, or park it until the authenticator code is entered. */
@Component
public class LoginSuccessHandler extends SavedRequestAwareAuthenticationSuccessHandler {

  private final MfaService mfa;
  private final UserService users;
  private final AuditService audit;
  private final HttpSessionSecurityContextRepository contextRepository = new HttpSessionSecurityContextRepository();

  public LoginSuccessHandler(MfaService mfa, UserService users, AuditService audit) {
    this.mfa = mfa;
    this.users = users;
    this.audit = audit;
    setDefaultTargetUrl("/account");
  }

  @Override
  public void onAuthenticationSuccess(HttpServletRequest req, HttpServletResponse res, Authentication auth)
      throws IOException, ServletException {
    UUID id = UUID.fromString(auth.getName());
    if (mfa.isEnabled(id)) {
      req.getSession().setAttribute(PendingMfa.ATTR, new PendingMfa(auth));
      SecurityContext empty = SecurityContextHolder.createEmptyContext();
      SecurityContextHolder.setContext(empty);
      contextRepository.saveContext(empty, req, res); // not signed in yet
      res.sendRedirect(req.getContextPath() + "/mfa");
      return;
    }
    complete(req, res, auth, "password");
  }

  /** Second step passed (or none needed): the person is now signed in. */
  public void complete(HttpServletRequest req, HttpServletResponse res, Authentication auth, String how)
      throws IOException, ServletException {
    UUID id = UUID.fromString(auth.getName());
    users.recordLogin(id);
    audit.record(users.findById(id).map(u -> u.email()).orElse(id.toString()), "LOGIN_SUCCESS", id.toString(), how);
    super.onAuthenticationSuccess(req, res, auth);
  }

  /** Forget any partial sign-in (e.g. a Google login that was then refused). */
  public void signOut(HttpServletRequest req, HttpServletResponse res) {
    SecurityContext empty = SecurityContextHolder.createEmptyContext();
    SecurityContextHolder.setContext(empty);
    contextRepository.saveContext(empty, req, res);
  }

  public void signIn(HttpServletRequest req, HttpServletResponse res, Authentication auth) {
    SecurityContext ctx = SecurityContextHolder.createEmptyContext();
    ctx.setAuthentication(auth);
    SecurityContextHolder.setContext(ctx);
    contextRepository.saveContext(ctx, req, res);
  }
}
