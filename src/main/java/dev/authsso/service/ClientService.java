package dev.authsso.service;

import java.net.URI;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.*;
import java.util.regex.Pattern;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Registers apps (OAuth clients) at runtime - no code change or restart needed to onboard a new app. */
@Service
public class ClientService {

  public enum Type { SPA, WEB, M2M }

  public static final List<String> STANDARD_SCOPES = List.of("openid", "profile", "email", "phone", "offline_access");
  private static final Pattern CLIENT_ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._\\-]{2,99}");
  private static final Pattern SCOPE = Pattern.compile("[\\x21\\x23-\\x5B\\x5D-\\x7E]+");

  /** What the admin form submits. */
  public record Form(
      String name, String clientId, Type type, String redirectUris, String postLogoutRedirectUris,
      Set<String> scopes, String extraScopes, boolean requireConsent, boolean requirePkce,
      int accessTokenMinutes, int refreshTokenDays) {}

  public record View(
      String id, String clientId, String name, Type type, List<String> redirectUris, List<String> postLogoutRedirectUris,
      List<String> scopes, boolean requireConsent, boolean requirePkce, int accessTokenMinutes, int refreshTokenDays) {}

  public record Created(String id, String plainSecret) {}

  private final JdbcRegisteredClientRepository repo;
  private final JdbcClient jdbc;
  private final PasswordEncoder encoder;
  private final SecureRandom random = new SecureRandom();

  public ClientService(JdbcRegisteredClientRepository repo, JdbcClient jdbc, PasswordEncoder encoder) {
    this.repo = repo;
    this.jdbc = jdbc;
    this.encoder = encoder;
  }

  // ── reading ──────────────────────────────────────────────────────────────────────────────────
  public List<View> list() {
    return jdbc.sql("SELECT id FROM oauth2_registered_client ORDER BY lower(client_name)").query(String.class).list().stream()
        .map(this::find).flatMap(Optional::stream).toList();
  }

  public Optional<View> find(String id) {
    return Optional.ofNullable(repo.findById(id)).map(ClientService::view);
  }

  public Optional<View> findByClientId(String clientId) {
    return Optional.ofNullable(repo.findByClientId(clientId)).map(ClientService::view);
  }

  static View view(RegisteredClient c) {
    Type type = c.getClientAuthenticationMethods().contains(ClientAuthenticationMethod.NONE) ? Type.SPA
        : c.getAuthorizationGrantTypes().contains(AuthorizationGrantType.CLIENT_CREDENTIALS) ? Type.M2M : Type.WEB;
    return new View(c.getId(), c.getClientId(), c.getClientName(), type,
        c.getRedirectUris().stream().sorted().toList(), c.getPostLogoutRedirectUris().stream().sorted().toList(),
        c.getScopes().stream().sorted().toList(), c.getClientSettings().isRequireAuthorizationConsent(),
        c.getClientSettings().isRequireProofKey(),
        (int) c.getTokenSettings().getAccessTokenTimeToLive().toMinutes(),
        (int) c.getTokenSettings().getRefreshTokenTimeToLive().toDays());
  }

  // ── writing ──────────────────────────────────────────────────────────────────────────────────
  @Transactional
  public Created create(Form f) {
    String name = f.name() == null ? "" : f.name().trim();
    if (name.isEmpty() || name.length() > 200) throw new IllegalArgumentException("App name is required (max 200 characters).");
    String clientId = f.clientId() == null || f.clientId().isBlank() ? "app-" + randomHex(6) : f.clientId().trim();
    if (!CLIENT_ID.matcher(clientId).matches()) throw new IllegalArgumentException("Client ID must be 3-100 characters: letters, digits, . _ -");
    if (repo.findByClientId(clientId) != null) throw new IllegalArgumentException("Client ID '" + clientId + "' is already used.");
    if (f.type() == null) throw new IllegalArgumentException("Choose an app type.");

    RegisteredClient.Builder b = RegisteredClient.withId(UUID.randomUUID().toString()).clientId(clientId).clientName(name);
    String secret = null;
    switch (f.type()) {
      case SPA -> b.clientAuthenticationMethod(ClientAuthenticationMethod.NONE);
      case WEB, M2M -> {
        secret = randomSecret();
        b.clientSecret(encoder.encode(secret))
            .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
            .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_POST);
      }
    }
    apply(b, f);
    repo.save(b.build());
    return new Created(repo.findByClientId(clientId).getId(), secret);
  }

  @Transactional
  public void update(String id, Form f) {
    RegisteredClient existing = repo.findById(id);
    if (existing == null) throw new IllegalArgumentException("Unknown app.");
    String name = f.name() == null ? "" : f.name().trim();
    if (name.isEmpty() || name.length() > 200) throw new IllegalArgumentException("App name is required (max 200 characters).");
    RegisteredClient.Builder b = RegisteredClient.from(existing).clientName(name);
    b.authorizationGrantTypes(g -> g.clear());
    b.redirectUris(r -> r.clear());
    b.postLogoutRedirectUris(r -> r.clear());
    b.scopes(s -> s.clear());
    Type type = view(existing).type();
    apply(b, new Form(name, existing.getClientId(), type, f.redirectUris(), f.postLogoutRedirectUris(), f.scopes(), f.extraScopes(),
        f.requireConsent(), f.requirePkce(), f.accessTokenMinutes(), f.refreshTokenDays()));
    repo.save(b.build());
  }

  private void apply(RegisteredClient.Builder b, Form f) {
    boolean m2m = f.type() == Type.M2M;
    if (m2m) {
      b.authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS);
    } else {
      b.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN);
      List<String> redirects = lines(f.redirectUris());
      if (redirects.isEmpty()) throw new IllegalArgumentException("Add at least one redirect URI.");
      redirects.forEach(u -> b.redirectUri(checkUri(u, "Redirect URI")));
      lines(f.postLogoutRedirectUris()).forEach(u -> b.postLogoutRedirectUri(checkUri(u, "Post-logout redirect URI")));
    }
    Set<String> scopes = new LinkedHashSet<>();
    if (!m2m) {
      scopes.add("openid");
      for (String s : STANDARD_SCOPES) if (f.scopes() != null && f.scopes().contains(s)) scopes.add(s);
    }
    if (f.extraScopes() != null) {
      for (String s : f.extraScopes().trim().split("[\\s,]+")) {
        if (s.isEmpty()) continue;
        if (!SCOPE.matcher(s).matches()) throw new IllegalArgumentException("Invalid scope '" + s + "'.");
        scopes.add(s);
      }
    }
    scopes.forEach(b::scope);
    if (f.accessTokenMinutes() < 1 || f.accessTokenMinutes() > 1440) throw new IllegalArgumentException("Access token lifetime must be 1-1440 minutes.");
    if (f.refreshTokenDays() < 1 || f.refreshTokenDays() > 365) throw new IllegalArgumentException("Refresh token lifetime must be 1-365 days.");
    b.clientSettings(ClientSettings.builder()
        .requireAuthorizationConsent(!m2m && f.requireConsent())
        .requireProofKey(!m2m && (f.type() == Type.SPA || f.requirePkce()))
        .build());
    b.tokenSettings(TokenSettings.builder()
        .accessTokenTimeToLive(Duration.ofMinutes(f.accessTokenMinutes()))
        .refreshTokenTimeToLive(Duration.ofDays(f.refreshTokenDays()))
        .reuseRefreshTokens(false) // refresh tokens rotate: a stolen one stops working after the real client refreshes
        .build());
  }

  /** New secret for a confidential app; the old one stops working at once. Returns the plain secret (shown once). */
  public String rotateSecret(String id) {
    RegisteredClient c = repo.findById(id);
    if (c == null || c.getClientSecret() == null) throw new IllegalArgumentException("This app has no client secret.");
    String secret = randomSecret();
    repo.save(RegisteredClient.from(c).clientSecret(encoder.encode(secret)).build());
    return secret;
  }

  @Transactional
  public void delete(String id) {
    jdbc.sql("DELETE FROM oauth2_authorization WHERE registered_client_id=?").param(id).update();
    jdbc.sql("DELETE FROM oauth2_authorization_consent WHERE registered_client_id=?").param(id).update();
    jdbc.sql("DELETE FROM oauth2_registered_client WHERE id=?").param(id).update(); // roles & permissions cascade
  }

  // ── helpers ──────────────────────────────────────────────────────────────────────────────────
  private static List<String> lines(String s) {
    if (s == null) return List.of();
    return Arrays.stream(s.split("[\\r\\n]+")).map(String::trim).filter(x -> !x.isEmpty()).distinct().toList();
  }

  /** Absolute URI, no fragment, no wildcard; plain http only for loopback. Custom schemes allowed (mobile apps). */
  static String checkUri(String u, String what) {
    try {
      URI uri = URI.create(u);
      if (!uri.isAbsolute() || uri.getFragment() != null || u.contains("*")) throw new IllegalArgumentException();
      String scheme = uri.getScheme().toLowerCase();
      if (scheme.equals("javascript") || scheme.equals("data")) throw new IllegalArgumentException();
      if (scheme.equals("http")) {
        String h = uri.getHost();
        if (h == null || !(h.equals("localhost") || h.equals("127.0.0.1") || h.equals("[::1]"))) {
          throw new IllegalArgumentException(what + " '" + u + "' must use https (http is allowed only for localhost).");
        }
      }
      return u;
    } catch (IllegalArgumentException e) {
      if (e.getMessage() != null && e.getMessage().contains("must use https")) throw e;
      throw new IllegalArgumentException(what + " '" + u + "' is not valid: use an absolute URI with no # fragment and no wildcard.");
    }
  }

  private String randomHex(int bytes) {
    byte[] b = new byte[bytes];
    random.nextBytes(b);
    return HexFormat.of().formatHex(b);
  }

  private String randomSecret() {
    byte[] b = new byte[32];
    random.nextBytes(b);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
  }
}
