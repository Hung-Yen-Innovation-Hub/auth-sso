package dev.authsso.service;

import dev.authsso.config.AuthProperties;
import dev.authsso.model.UserAccount;
import java.util.Arrays;
import java.util.Optional;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Turns "this person authenticated at Google" into one of our accounts.
 *  1. Known identity (provider + sub)           -> that account.
 *  2. Verified email matches an account         -> link it (an invited account is activated: Google proved the mailbox).
 *  3. Otherwise                                 -> sign-up: create the account (optionally limited to some email domains).
 * A deactivated account is always refused, and an unverified email is never trusted.
 */
@Service
public class SocialAccountService {

  public record Result(UserAccount user, String reason) {
    public boolean ok() {
      return user != null;
    }
  }

  private final UserService users;
  private final IdentityService identities;
  private final AuditService audit;
  private final AuthProperties props;

  public SocialAccountService(UserService users, IdentityService identities, AuditService audit, AuthProperties props) {
    this.users = users;
    this.identities = identities;
    this.audit = audit;
    this.props = props;
  }

  private static Result fail(String reason) {
    return new Result(null, reason);
  }

  boolean domainAllowed(String email) {
    String csv = props.google() == null ? null : props.google().allowedDomains();
    if (csv == null || csv.isBlank()) return true;
    String domain = email.substring(email.lastIndexOf('@') + 1).toLowerCase();
    return Arrays.stream(csv.split("[,\\s]+")).map(String::toLowerCase).anyMatch(domain::equals);
  }

  @Transactional
  public Result resolve(String provider, String sub, String email, boolean emailVerified, String givenName, String familyName, String picture) {
    if (sub == null || sub.isBlank()) return fail("failed");

    // 1. returning visitor
    Optional<UUID> linked = identities.findUserId(provider, sub);
    if (linked.isPresent()) {
      Optional<UserAccount> u = users.findById(linked.get());
      if (u.isEmpty()) return fail("failed");
      return u.get().active() ? new Result(u.get(), null) : fail("disabled");
    }

    if (email == null || email.isBlank() || !emailVerified) return fail("unverified");

    // 2. same verified email as an existing account
    Optional<UserAccount> existing = users.findByEmail(email);
    if (existing.isPresent()) {
      UserAccount u = existing.get();
      if (u.status().equals("INACTIVE")) return fail("disabled");
      users.markVerifiedAndActive(u.id());
      users.setPictureIfEmpty(u.id(), picture);
      identities.link(u.id(), provider, sub, email);
      audit.record(provider, "IDENTITY_LINKED", u.id().toString(), email + (u.status().equals("INVITED") ? " (invitation accepted via " + provider + ")" : ""));
      return new Result(users.findById(u.id()).orElseThrow(), null);
    }

    // 3. sign-up
    if (!domainAllowed(email)) {
      audit.record(provider, "SIGNUP_REFUSED", email, "email domain not allowed");
      return fail("domain");
    }
    UUID id = users.create(new UserService.NewUser(email, givenName, familyName, null, null, null, "ACTIVE", false));
    users.markVerifiedAndActive(id);
    users.setPictureIfEmpty(id, picture);
    identities.link(id, provider, sub, email);
    audit.record(provider, "USER_CREATED", id.toString(), email + " (signed up with " + provider + ")");
    return new Result(users.findById(id).orElseThrow(), null);
  }
}
