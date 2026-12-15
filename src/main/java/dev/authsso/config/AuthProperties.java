package dev.authsso.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "auth")
public record AuthProperties(
    String issuerUri,
    String publicUrl,
    String encryptionKey,
    Security security,
    Mail mail,
    BootstrapAdmin bootstrapAdmin,
    Mfa mfa,
    Google google) {

  public record Security(int maxFailedAttempts, int lockMinutes) {}

  public record Mail(String from, int activationTtlHours, int resetTtlMinutes) {}

  public record BootstrapAdmin(String email, String password) {}

  public record Mfa(String issuer) {}

  public record Google(String clientId, String clientSecret, String allowedDomains, String issuerUri) {
    public boolean enabled() {
      return clientId != null && !clientId.isBlank() && clientSecret != null && !clientSecret.isBlank();
    }
  }
}
