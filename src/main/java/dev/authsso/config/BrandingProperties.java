package dev.authsso.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** Look of the public pages. Every deployment can set its own name, colour and logo without code changes. */
@ConfigurationProperties(prefix = "auth.branding")
public record BrandingProperties(
    String name, String tagline, String primaryColor, String logoUrl, String supportEmail) {

  public BrandingProperties {
    if (name == null || name.isBlank()) name = "Auth SSO";
    if (tagline == null || tagline.isBlank()) tagline = "One account for all your apps";
    if (primaryColor == null || !primaryColor.matches("#[0-9a-fA-F]{6}")) primaryColor = "#4f46e5";
  }
}
