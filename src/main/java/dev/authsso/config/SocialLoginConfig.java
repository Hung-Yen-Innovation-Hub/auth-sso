package dev.authsso.config;

import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.oauth2.client.CommonOAuth2Provider;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.ClientRegistrations;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;

/** "Continue with Google" exists only when a Google client id and secret are configured. */
@Configuration
public class SocialLoginConfig {

  @Bean
  @ConditionalOnExpression("!'${auth.google.client-id:}'.isBlank() and !'${auth.google.client-secret:}'.isBlank()")
  public ClientRegistrationRepository clientRegistrationRepository(AuthProperties props) {
    AuthProperties.Google g = props.google();
    ClientRegistration.Builder b = g.issuerUri() != null && !g.issuerUri().isBlank()
        ? ClientRegistrations.fromIssuerLocation(g.issuerUri()).registrationId("google")   // a mock provider, for tests
        : CommonOAuth2Provider.GOOGLE.getBuilder("google");                               // real Google, no network at startup
    return new InMemoryClientRegistrationRepository(
        b.clientId(g.clientId().trim()).clientSecret(g.clientSecret().trim()).scope("openid", "profile", "email").clientName("Google").build());
  }
}
