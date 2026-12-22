package dev.authsso.security;

import dev.authsso.model.UserAccount;
import dev.authsso.service.AuditService;
import dev.authsso.service.SocialAccountService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.CredentialsContainer;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;

/**
 * Google has authenticated the person. Map them to one of our accounts and sign them in exactly like a password login
 * would: the principal becomes the plain {@code User} named by our account id (Spring Authorization Server stores the
 * principal as JSON with a class allow-list, so Google's OidcUser object must not leak into our session).
 * Two-step verification is skipped: Google already enforced its own.
 */
@Component
public class SocialLoginSuccessHandler implements AuthenticationSuccessHandler {

  private static final Logger log = LoggerFactory.getLogger(SocialLoginSuccessHandler.class);
  private final SocialAccountService accounts;
  private final LoginSuccessHandler login;
  private final DbUserDetailsService details;
  private final AuditService audit;
  private final SocialLoginFailureHandler failure;

  public SocialLoginSuccessHandler(SocialAccountService accounts, LoginSuccessHandler login, DbUserDetailsService details, AuditService audit,
      SocialLoginFailureHandler failure) {
    this.accounts = accounts;
    this.login = login;
    this.details = details;
    this.audit = audit;
    this.failure = failure;
  }

  @Override
  public void onAuthenticationSuccess(HttpServletRequest req, HttpServletResponse res, Authentication auth) throws IOException, jakarta.servlet.ServletException {
    if (!(auth instanceof OAuth2AuthenticationToken token) || !(token.getPrincipal() instanceof OidcUser oidc)) {
      reject(req, res, "failed", null);
      return;
    }
    String provider = token.getAuthorizedClientRegistrationId();
    SocialAccountService.Result r;
    try {
      r = accounts.resolve(provider, oidc.getSubject(), oidc.getEmail(), Boolean.TRUE.equals(oidc.getEmailVerified()),
          oidc.getGivenName(), oidc.getFamilyName(), oidc.getPicture());
    } catch (DataAccessException e) {
      log.warn("social sign-in could not be completed: {}", e.toString());
      reject(req, res, "failed", oidc.getEmail());
      return;
    }
    if (!r.ok()) {
      reject(req, res, r.reason(), oidc.getEmail());
      return;
    }
    UserAccount user = r.user();
    UserDetails ud = details.loadUserByUsername(user.email());
    ((CredentialsContainer) ud).eraseCredentials();
    // The "factor" says how and when they authenticated; it becomes the ID token's auth_time. A password login gets
    // one from Spring Security automatically; here we add it ourselves.
    List<GrantedAuthority> authorities = new ArrayList<>(ud.getAuthorities());
    authorities.add(FactorGrantedAuthority.withAuthority(FactorGrantedAuthority.AUTHORIZATION_CODE_AUTHORITY).build());
    UsernamePasswordAuthenticationToken ours = UsernamePasswordAuthenticationToken.authenticated(ud, null, authorities);
    ours.setDetails(new WebAuthenticationDetailsSource().buildDetails(req));
    login.signIn(req, res, ours); // replaces Google's authentication in the session
    login.complete(req, res, ours, provider);
  }

  private void reject(HttpServletRequest req, HttpServletResponse res, String reason, String email) throws IOException {
    login.signOut(req, res);
    audit.record(null, "LOGIN_FAILURE", email, "social sign-in refused: " + reason);
    failure.fail(req, res, reason);
  }
}
