package dev.authsso.service;

import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public class PasswordPolicy {

  public static final int MIN_LENGTH = 10;

  /** Returns an error message, or empty when the password is acceptable. */
  public Optional<String> check(String password, String email) {
    if (password == null || password.length() < MIN_LENGTH) {
      return Optional.of("Password must be at least " + MIN_LENGTH + " characters.");
    }
    if (password.length() > 128) return Optional.of("Password is too long (max 128 characters).");
    boolean letter = password.chars().anyMatch(Character::isLetter);
    boolean digit = password.chars().anyMatch(c -> !Character.isLetter(c));
    if (!letter || !digit) {
      return Optional.of("Password must contain a letter and at least one digit or symbol.");
    }
    if (email != null && password.equalsIgnoreCase(email)) {
      return Optional.of("Password must not be your email address.");
    }
    return Optional.empty();
  }
}
