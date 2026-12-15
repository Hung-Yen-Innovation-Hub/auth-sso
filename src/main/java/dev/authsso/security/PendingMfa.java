package dev.authsso.security;

import java.io.Serializable;
import java.time.Instant;
import org.springframework.security.core.Authentication;

/** A password-correct sign-in waiting for its second step. Lives in the browser session only. */
public class PendingMfa implements Serializable {
  public static final String ATTR = "AUTHSSO_PENDING_MFA";
  public static final int MAX_ATTEMPTS = 5;
  private static final long TTL_SECONDS = 300;

  private final Authentication authentication;
  private final Instant createdAt = Instant.now();
  private int attempts;

  public PendingMfa(Authentication authentication) {
    this.authentication = authentication;
  }

  public Authentication authentication() { return authentication; }
  public boolean expired() { return createdAt.plusSeconds(TTL_SECONDS).isBefore(Instant.now()); }
  public int fail() { return ++attempts; }
}
