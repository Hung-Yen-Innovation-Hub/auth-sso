package dev.authsso.service;

import dev.authsso.config.AuthProperties;
import dev.authsso.config.BrandingProperties;
import dev.authsso.model.UserAccount;
import java.time.Duration;
import org.springframework.stereotype.Service;

/** Invitation and password-reset links. When email is off or fails, the link is returned so an admin can pass it on. */
@Service
public class AccountMailService {

  public record Delivery(String link, boolean emailed) {}

  private final AccountTokenService tokens;
  private final MailService mail;
  private final AuthProperties props;
  private final BrandingProperties brand;

  public AccountMailService(AccountTokenService tokens, MailService mail, AuthProperties props, BrandingProperties brand) {
    this.tokens = tokens;
    this.mail = mail;
    this.props = props;
    this.brand = brand;
  }

  public boolean isEnabled() {
    return mail.isEnabled();
  }

  private String base() {
    String u = props.publicUrl();
    return u.endsWith("/") ? u.substring(0, u.length() - 1) : u;
  }

  public Delivery invite(UserAccount u) {
    Duration ttl = Duration.ofHours(props.mail().activationTtlHours());
    String link = base() + "/activate?token=" + tokens.issue(u.id(), AccountTokenService.Purpose.ACTIVATE, ttl);
    boolean sent = mail.sendAction(u.email(), brand.name(), "You're invited to " + brand.name(),
        "Welcome to " + brand.name(), "An account has been created for you. Set your password to activate it.",
        "Set your password", link, "This link works once and expires in " + props.mail().activationTtlHours() + " hours.");
    return new Delivery(link, sent);
  }

  public Delivery reset(UserAccount u) {
    Duration ttl = Duration.ofMinutes(props.mail().resetTtlMinutes());
    String link = base() + "/reset-password?token=" + tokens.issue(u.id(), AccountTokenService.Purpose.RESET, ttl);
    boolean sent = mail.sendAction(u.email(), brand.name(), "Reset your " + brand.name() + " password",
        "Reset your password", "We received a request to reset your password. If it was not you, ignore this email.",
        "Choose a new password", link, "This link works once and expires in " + props.mail().resetTtlMinutes() + " minutes.");
    return new Delivery(link, sent);
  }
}
