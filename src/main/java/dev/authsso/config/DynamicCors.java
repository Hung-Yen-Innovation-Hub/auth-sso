package dev.authsso.config;

import jakarta.servlet.http.HttpServletRequest;
import java.net.URI;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;

/**
 * Browser apps (SPAs) call /oauth2/token and /userinfo directly. Instead of a hand-kept allow-list, the allowed
 * origins are exactly the origins of the redirect URIs of registered apps - register an app and it just works.
 */
@Component("corsConfigurationSource")
public class DynamicCors implements CorsConfigurationSource {

  private static final long TTL_MS = 5_000;
  private final JdbcClient jdbc;
  private volatile Set<String> origins = Set.of();
  private volatile long loadedAt;

  public DynamicCors(JdbcClient jdbc) {
    this.jdbc = jdbc;
  }

  private Set<String> origins() {
    if (System.currentTimeMillis() - loadedAt > TTL_MS) {
      Set<String> o = new HashSet<>();
      for (String csv : jdbc.sql("SELECT redirect_uris FROM oauth2_registered_client WHERE redirect_uris IS NOT NULL").query(String.class).list()) {
        for (String u : csv.split(",")) {
          try {
            URI uri = URI.create(u.trim());
            if (uri.getScheme() != null && uri.getHost() != null && uri.getScheme().startsWith("http")) {
              o.add(uri.getScheme() + "://" + uri.getHost() + (uri.getPort() > 0 ? ":" + uri.getPort() : ""));
            }
          } catch (IllegalArgumentException ignored) {
          }
        }
      }
      origins = o;
      loadedAt = System.currentTimeMillis();
    }
    return origins;
  }

  @Override
  public CorsConfiguration getCorsConfiguration(HttpServletRequest request) {
    String origin = request.getHeader("Origin");
    if (origin == null || !origins().contains(origin)) return null;
    CorsConfiguration c = new CorsConfiguration();
    c.setAllowedOrigins(List.of(origin));
    c.setAllowedMethods(List.of("GET", "POST", "OPTIONS"));
    c.setAllowedHeaders(List.of("Authorization", "Content-Type"));
    c.setAllowCredentials(false);
    c.setMaxAge(3600L);
    return c;
  }
}
