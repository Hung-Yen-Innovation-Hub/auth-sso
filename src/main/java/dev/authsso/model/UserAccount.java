package dev.authsso.model;

import java.time.Instant;
import java.time.LocalDate;
import java.util.UUID;

public record UserAccount(
    UUID id,
    String email,
    boolean emailVerified,
    String passwordHash,
    String givenName,
    String familyName,
    String displayName,
    String phone,
    boolean phoneVerified,
    LocalDate birthdate,
    String locale,
    String zoneinfo,
    String pictureUrl,
    String status,
    boolean superAdmin,
    Instant lastLoginAt,
    Instant createdAt,
    Instant updatedAt,
    int failedAttempts,
    Instant lockedUntil) {

  public boolean active() {
    return "ACTIVE".equals(status);
  }

  public boolean locked() {
    return lockedUntil != null && lockedUntil.isAfter(Instant.now());
  }

  public String fullName() {
    String n = ((givenName == null ? "" : givenName) + " " + (familyName == null ? "" : familyName)).trim();
    return n.isEmpty() ? null : n;
  }

  /** The name to show people: display name, else full name, else email. */
  public String shownName() {
    if (displayName != null && !displayName.isBlank()) return displayName;
    String f = fullName();
    return f != null ? f : email;
  }
}
