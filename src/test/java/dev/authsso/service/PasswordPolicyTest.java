package dev.authsso.service;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

class PasswordPolicyTest {
  private final PasswordPolicy policy = new PasswordPolicy();

  @Test
  void acceptsAStrongPassword() {
    assertTrue(policy.check("correct-horse-9", "a@b.co").isEmpty());
  }

  @Test
  void rejectsShortNoDigitAndEmail() {
    assertTrue(policy.check("short1", "a@b.co").isPresent());
    assertTrue(policy.check("onlyletterslong", "a@b.co").isPresent());
    assertTrue(policy.check("1234567890123", "a@b.co").isPresent(), "digits only has no letter");
    assertTrue(policy.check("a@b.coa@b.co", "A@B.CO a@b.coa@b.co".split(" ")[1]).isPresent());
    assertTrue(policy.check(null, "a@b.co").isPresent());
    assertTrue(policy.check("x1".repeat(100), "a@b.co").isPresent(), "over 128 characters");
  }
}
