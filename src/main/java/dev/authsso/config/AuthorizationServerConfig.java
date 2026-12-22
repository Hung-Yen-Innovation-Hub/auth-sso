package dev.authsso.config;

import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import dev.authsso.security.IdpHintEntryPoint;
import dev.authsso.security.SelectAccountFilter;
import java.time.Instant;
import java.util.Collections;
import java.util.UUID;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.config.Customizer;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.DelegatingOAuth2TokenGenerator;
import org.springframework.security.oauth2.server.authorization.token.JwtGenerator;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.preauth.AbstractPreAuthenticatedProcessingFilter;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.web.filter.CorsFilter;

@Configuration
public class AuthorizationServerConfig {

  @Bean
  @Order(Ordered.HIGHEST_PRECEDENCE)
  public SecurityFilterChain authorizationServerChain(
      HttpSecurity http, RegisteredClientRepository clients, IdpHintEntryPoint entryPoint) throws Exception {
    http.oauth2AuthorizationServer(server -> {
          http.securityMatcher(server.getEndpointsMatcher()); // this chain serves only the protocol endpoints
          server
              .authorizationEndpoint(e -> e.consentPage("/oauth2/consent"))
              .oidc(Customizer.withDefaults())
              // PKCE-only public clients (SPAs, mobile) must be able to refresh without a secret.
              .clientAuthentication(ca -> ca
                  .authenticationConverter(new PublicClientRefreshTokenAuthenticationConverter())
                  .authenticationProvider(new PublicClientRefreshTokenAuthenticationProvider(clients)));
        })
        // After the library has checked the request (a bad one signs nobody out), before it is saved for the login.
        .addFilterAfter(new SelectAccountFilter(), AbstractPreAuthenticatedProcessingFilter.class)
        .authorizeHttpRequests(a -> a.anyRequest().authenticated())
        .oauth2ResourceServer(rs -> rs.jwt(Customizer.withDefaults())) // for /userinfo
        .exceptionHandling(ex -> {
          MediaTypeRequestMatcher html = new MediaTypeRequestMatcher(MediaType.TEXT_HTML);
          html.setIgnoredMediaTypes(Collections.singleton(MediaType.ALL));
          ex.defaultAuthenticationEntryPointFor(entryPoint, html);
        });
    return http.build();
  }

  @Bean
  public JdbcRegisteredClientRepository registeredClientRepository(JdbcTemplate jdbc) {
    return new JdbcRegisteredClientRepository(jdbc);
  }

  @Bean
  public OAuth2AuthorizationService authorizationService(JdbcTemplate jdbc, RegisteredClientRepository clients) {
    return new JdbcOAuth2AuthorizationService(jdbc, clients);
  }

  @Bean
  public OAuth2AuthorizationConsentService authorizationConsentService(JdbcTemplate jdbc, RegisteredClientRepository clients) {
    return new JdbcOAuth2AuthorizationConsentService(jdbc, clients);
  }

  @Bean
  public AuthorizationServerSettings authorizationServerSettings(AuthProperties props) {
    return AuthorizationServerSettings.builder().issuer(props.issuerUri()).build();
  }

  /**
   * JWT access/ID tokens (with our claims) plus refresh tokens. Spring's default generator never issues a refresh
   * token to a public client (browser/mobile apps); we do, because they rotate: each refresh token works once, so a
   * stolen copy is dead as soon as the real app refreshes.
   */
  @Bean
  public OAuth2TokenGenerator<OAuth2Token> tokenGenerator(JWKSource<SecurityContext> jwkSource, TokenCustomizer customizer) {
    JwtGenerator jwt = new JwtGenerator(new NimbusJwtEncoder(jwkSource));
    jwt.setJwtCustomizer(customizer);
    OAuth2TokenGenerator<OAuth2RefreshToken> refresh = (OAuth2TokenContext ctx) -> {
      if (!OAuth2TokenType.REFRESH_TOKEN.equals(ctx.getTokenType())) return null;
      if (!ctx.getRegisteredClient().getAuthorizationGrantTypes().contains(AuthorizationGrantType.REFRESH_TOKEN)) return null;
      Instant now = Instant.now();
      return new OAuth2RefreshToken(UUID.randomUUID() + "." + UUID.randomUUID(), now, now.plus(ctx.getRegisteredClient().getTokenSettings().getRefreshTokenTimeToLive()));
    };
    return new DelegatingOAuth2TokenGenerator(jwt, refresh);
  }

  /**
   * CORS for browser apps calling the token / userinfo / discovery endpoints. A servlet filter (not Spring Security's
   * CORS support) because preflight OPTIONS requests are not matched by the authorization-server chain. The allowed
   * origins come from the registered apps' redirect URIs - see {@link DynamicCors}.
   */
  @Bean
  public FilterRegistrationBean<CorsFilter> oauthCorsFilter(DynamicCors cors) {
    FilterRegistrationBean<CorsFilter> reg = new FilterRegistrationBean<>(new CorsFilter(cors));
    reg.addUrlPatterns("/oauth2/*", "/userinfo", "/connect/*", "/.well-known/*");
    reg.setOrder(Ordered.HIGHEST_PRECEDENCE);
    return reg;
  }
}
