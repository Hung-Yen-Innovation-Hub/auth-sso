package dev.authsso.config;

import dev.authsso.model.Access;
import dev.authsso.model.UserAccount;
import dev.authsso.service.RoleService;
import dev.authsso.service.UserService;
import java.util.ArrayList;
import java.util.Set;
import java.util.UUID;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.stereotype.Component;

/**
 * What goes into tokens. This is the whole contract with other apps:
 *   sub          the account's immutable id
 *   roles        the user's role names in the requesting app
 *   permissions  the union of those roles' permissions in the requesting app
 *   + profile / email / phone claims, only for the scopes the app was granted
 * Resource servers can authorise from the token alone, with no call back here.
 */
@Component
public class TokenCustomizer implements OAuth2TokenCustomizer<JwtEncodingContext> {

  private final UserService users;
  private final RoleService roles;

  public TokenCustomizer(UserService users, RoleService roles) {
    this.users = users;
    this.roles = roles;
  }

  @Override
  public void customize(JwtEncodingContext ctx) {
    boolean access = OAuth2TokenType.ACCESS_TOKEN.equals(ctx.getTokenType());
    boolean id = "id_token".equals(ctx.getTokenType().getValue());
    if (!access && !id) return;
    if (AuthorizationGrantType.CLIENT_CREDENTIALS.equals(ctx.getAuthorizationGrantType())) return;

    UUID userId;
    try {
      userId = UUID.fromString(ctx.getPrincipal().getName());
    } catch (IllegalArgumentException e) {
      return;
    }
    // A deactivated or deleted account gets no new tokens, even with a still-valid refresh token.
    UserAccount u = users.findById(userId).filter(UserAccount::active)
        .orElseThrow(() -> new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.ACCESS_DENIED, "The account is not active.", null)));

    JwtClaimsSet.Builder c = ctx.getClaims();
    Set<String> scopes = ctx.getAuthorizedScopes();
    if (scopes.contains("profile")) {
      c.claim("name", u.shownName());
      if (u.givenName() != null) c.claim("given_name", u.givenName());
      if (u.familyName() != null) c.claim("family_name", u.familyName());
      if (u.pictureUrl() != null) c.claim("picture", u.pictureUrl());
      if (u.birthdate() != null) c.claim("birthdate", u.birthdate().toString());
      if (u.locale() != null) c.claim("locale", u.locale());
      if (u.zoneinfo() != null) c.claim("zoneinfo", u.zoneinfo());
    }
    if (scopes.contains("email") && u.email().contains("@")) { // the built-in admin has no email
      c.claim("email", u.email());
      c.claim("email_verified", u.emailVerified());
    }
    if (scopes.contains("phone") && u.phone() != null) {
      c.claim("phone_number", u.phone());
      c.claim("phone_number_verified", u.phoneVerified());
    }
    Access a = roles.resolve(ctx.getRegisteredClient().getId(), userId);
    c.claim("roles", new ArrayList<>(a.roles()));  // plain lists: SAS stores claims as JSON with a class allow-list
    c.claim("permissions", new ArrayList<>(a.permissions()));
  }
}
