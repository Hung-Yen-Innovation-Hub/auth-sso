package dev.authsso.model;

import java.time.Instant;

public record AuditEntry(long id, Instant at, String actor, String action, String target, String detail, String ip) {}
