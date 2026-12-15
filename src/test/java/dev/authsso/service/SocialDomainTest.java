package dev.authsso.service;

import static org.junit.jupiter.api.Assertions.*;

import dev.authsso.config.AuthProperties;
import org.junit.jupiter.api.Test;

class SocialDomainTest {
  private static SocialAccountService with(String allowed) {
    return new SocialAccountService(null, null, null,
        new AuthProperties(null, null, null, null, null, null, null, new AuthProperties.Google("id", "secret", allowed, null)));
  }

  @Test
  void emptyListAllowsEveryone() {
    assertTrue(with("").domainAllowed("a@anything.com"));
    assertTrue(with(null).domainAllowed("a@anything.com"));
  }

  @Test
  void listRestrictsByExactDomainCaseInsensitively() {
    SocialAccountService s = with("Company.com, partner.org");
    assertTrue(s.domainAllowed("a@company.com"));
    assertTrue(s.domainAllowed("A@PARTNER.ORG"));
    assertFalse(s.domainAllowed("a@evil-company.com"));
    assertFalse(s.domainAllowed("a@company.com.evil.io"));
    assertFalse(s.domainAllowed("a@sub.company.com"));
  }
}
