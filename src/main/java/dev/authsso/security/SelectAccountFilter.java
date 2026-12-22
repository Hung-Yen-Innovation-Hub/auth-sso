package dev.authsso.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * {@code prompt=select_account} on an authorize request: the app wants the person to choose an account, even when
 * somebody is signed in here (a shared computer). Spring Authorization Server ignores this value, so we end the present
 * sign-in and let the request continue as one that needs a login.
 *
 * <p>The request goes on, and is saved, <b>without</b> {@code select_account}. After the sign-in it is an ordinary
 * request, so it cannot ask a second time or loop.
 */
public class SelectAccountFilter extends OncePerRequestFilter {

  private static final String SELECT_ACCOUNT = "select_account";
  /** In the session while the latest authorize request waits for an account to be chosen. */
  private static final String ATTR = "AUTHSSO_SELECT_ACCOUNT";

  private final SecurityContextLogoutHandler logout = new SecurityContextLogoutHandler();

  @Override
  protected boolean shouldNotFilter(HttpServletRequest req) {
    return !("GET".equals(req.getMethod()) && "/oauth2/authorize".equals(req.getServletPath()));
  }

  @Override
  protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws ServletException, IOException {
    String rest = withoutSelectAccount(req.getQueryString());
    if (rest == null) {
      HttpSession session = req.getSession(false);
      if (session != null) session.removeAttribute(ATTR);
      chain.doFilter(req, res);
      return;
    }
    Authentication present = SecurityContextHolder.getContext().getAuthentication();
    if (present != null) logout.logout(req, res, present); // nobody signed in: keep the session, another tab may be using it
    req.getSession().setAttribute(ATTR, Boolean.TRUE);
    chain.doFilter(new HttpServletRequestWrapper(req) {
      @Override
      public String getQueryString() { // the saved request is replayed from this
        return rest;
      }
    }, res);
  }

  /** Spring's resolver, plus {@code prompt=select_account} for the provider when the app asked for it. */
  public static OAuth2AuthorizationRequestResolver resolver(ClientRegistrationRepository providers) {
    var standard = new DefaultOAuth2AuthorizationRequestResolver(providers,
        OAuth2AuthorizationRequestRedirectFilter.DEFAULT_AUTHORIZATION_REQUEST_BASE_URI);
    return new OAuth2AuthorizationRequestResolver() {
      @Override
      public OAuth2AuthorizationRequest resolve(HttpServletRequest req) {
        return withPrompt(req, standard.resolve(req));
      }

      @Override
      public OAuth2AuthorizationRequest resolve(HttpServletRequest req, String registrationId) {
        return withPrompt(req, standard.resolve(req, registrationId));
      }
    };
  }

  private static OAuth2AuthorizationRequest withPrompt(HttpServletRequest req, OAuth2AuthorizationRequest r) {
    HttpSession session = req.getSession(false);
    if (r == null || session == null || session.getAttribute(ATTR) == null) return r;
    return OAuth2AuthorizationRequest.from(r).additionalParameters(p -> p.put("prompt", SELECT_ACCOUNT)).build();
  }

  /**
   * The query without the prompt value {@code select_account}, or null when there is nothing to do. Detecting and
   * removing are one step on purpose: a spelling that is detected but not removed would loop.
   */
  static String withoutSelectAccount(String query) {
    if (query == null) return null;
    boolean found = false;
    List<String> kept = new ArrayList<>();
    for (String pair : query.split("&")) {
      int eq = pair.indexOf('=');
      if (eq < 0 || !"prompt".equals(decode(pair.substring(0, eq)))) {
        kept.add(pair);
        continue;
      }
      List<String> values = new ArrayList<>(Arrays.asList(decode(pair.substring(eq + 1)).split(" ")));
      if (values.contains("none")) return null; // contradicts select_account; the library answers with an error
      if (!values.removeIf(SELECT_ACCOUNT::equals)) {
        kept.add(pair);
        continue;
      }
      found = true;
      if (!values.isEmpty()) kept.add("prompt=" + URLEncoder.encode(String.join(" ", values), StandardCharsets.UTF_8));
    }
    return found ? String.join("&", kept) : null;
  }

  private static String decode(String s) {
    try {
      return URLDecoder.decode(s, StandardCharsets.UTF_8);
    } catch (IllegalArgumentException malformed) {
      return s;
    }
  }
}
