package dev.authsso.security;

import dev.authsso.service.AuditService;
import dev.authsso.service.UserService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.stereotype.Component;

/** Counts wrong passwords and locks the account after too many. The message never says whether the email exists. */
@Component
public class LoginFailureHandler implements AuthenticationFailureHandler {

  public static final String LOCKED_ATTR = "AUTHSSO_LOGIN_LOCKED";

  private final UserService users;
  private final AuditService audit;

  public LoginFailureHandler(UserService users, AuditService audit) {
    this.users = users;
    this.audit = audit;
  }

  @Override
  public void onAuthenticationFailure(HttpServletRequest req, HttpServletResponse res, AuthenticationException ex) throws IOException {
    String email = req.getParameter("username");
    boolean locked = ex instanceof LockedException;
    String detail = locked ? "account locked" : "bad credentials";
    if (ex instanceof BadCredentialsException && email != null) {
      var user = users.findByEmail(email).filter(u -> u.active());
      if (user.isPresent() && users.registerFailure(user.get().id()).locked()) {
        locked = true;
        audit.record(null, "LOGIN_LOCKED", email, "too many failed attempts");
        detail = "bad credentials; account now locked";
      }
    }
    audit.record(null, "LOGIN_FAILURE", email, detail);
    if (locked) req.getSession().setAttribute(LOCKED_ATTR, Boolean.TRUE);
    res.sendRedirect(req.getContextPath() + "/login?error");
  }
}
