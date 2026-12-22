package dev.authsso.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationValidator;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.web.util.UriUtils;

/**
 * A provider sign-in failed: cancelled, unverified email, disabled account. An app that sent an {@code idp_hint} skipped
 * our login page, so the person goes back to that app with {@code error=access_denied}. Everybody else gets our login
 * page, which says why.
 */
@Component
public class SocialLoginFailureHandler implements AuthenticationFailureHandler {

  private final RegisteredClientRepository clients;
  private final HttpSessionRequestCache requestCache = new HttpSessionRequestCache();

  public SocialLoginFailureHandler(RegisteredClientRepository clients) {
    this.clients = clients;
  }

  @Override
  public void onAuthenticationFailure(HttpServletRequest req, HttpServletResponse res, AuthenticationException ex) throws IOException {
    fail(req, res, "failed");
  }

  public void fail(HttpServletRequest req, HttpServletResponse res, String reason) throws IOException {
    SavedRequest saved = requestCache.getRequest(req, res);
    String redirectUri = saved == null || saved.getParameterValues(IdpHintEntryPoint.PARAM) == null ? null : registeredRedirectUri(saved);
    if (redirectUri == null) {
      res.sendRedirect(req.getContextPath() + "/login?social=" + reason);
      return;
    }
    requestCache.removeRequest(req, res); // answered: a later sign-in must not resume it
    UriComponentsBuilder uri = UriComponentsBuilder.fromUriString(redirectUri)
        .queryParam(OAuth2ParameterNames.ERROR, OAuth2ErrorCodes.ACCESS_DENIED);
    String state = single(saved, OAuth2ParameterNames.STATE);
    if (state != null) uri.queryParam(OAuth2ParameterNames.STATE, UriUtils.encode(state, StandardCharsets.UTF_8));
    res.sendRedirect(uri.build(true).toUriString());
  }

  /**
   * The redirect URI of the saved request if it is registered for its client, else null. Being saved proves nothing: any
   * page that needs a sign-in is saved with whatever parameters it had, and an authorize request with a request_uri is
   * saved before its other parameters are checked.
   */
  private String registeredRedirectUri(SavedRequest saved) {
    String clientId = single(saved, OAuth2ParameterNames.CLIENT_ID);
    String redirectUri = single(saved, OAuth2ParameterNames.REDIRECT_URI);
    RegisteredClient client = clientId == null ? null : clients.findByClientId(clientId);
    if (client == null || redirectUri == null) return null;
    var request = new OAuth2AuthorizationCodeRequestAuthenticationToken("/oauth2/authorize", clientId,
        new AnonymousAuthenticationToken("anonymous", "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS")),
        redirectUri, null, Set.of(), null);
    try { // the same check as the authorization endpoint, so both accept the same URIs
      OAuth2AuthorizationCodeRequestAuthenticationValidator.DEFAULT_REDIRECT_URI_VALIDATOR.accept(
          OAuth2AuthorizationCodeRequestAuthenticationContext.with(request).registeredClient(client).build());
      return redirectUri;
    } catch (OAuth2AuthenticationException e) {
      return null;
    }
  }

  private static String single(SavedRequest saved, String name) {
    String[] values = saved.getParameterValues(name);
    return values != null && values.length == 1 && StringUtils.hasText(values[0]) ? values[0] : null;
  }
}
