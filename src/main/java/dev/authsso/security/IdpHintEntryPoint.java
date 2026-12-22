package dev.authsso.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.stereotype.Component;

/**
 * Where a person who is not signed in goes: our login page, or straight to the provider the app named with
 * {@code idp_hint} (e.g. {@code idp_hint=google}). The hint only selects one of the configured providers.
 */
@Component
public class IdpHintEntryPoint extends LoginUrlAuthenticationEntryPoint {

  public static final String PARAM = "idp_hint";

  private final ObjectProvider<ClientRegistrationRepository> social;

  public IdpHintEntryPoint(ObjectProvider<ClientRegistrationRepository> social) {
    super("/login");
    this.social = social;
  }

  @Override
  protected String determineUrlToUseForThisRequest(HttpServletRequest req, HttpServletResponse res, AuthenticationException ex) {
    String[] hints = req.getParameterValues(PARAM);
    ClientRegistrationRepository repo = social.getIfAvailable();
    if (repo != null && hints != null && hints.length == 1 && !hints[0].isBlank()) {
      ClientRegistration provider = repo.findByRegistrationId(hints[0]);
      if (provider != null) return "/oauth2/authorization/" + provider.getRegistrationId();
    }
    return super.determineUrlToUseForThisRequest(req, res, ex);
  }
}
