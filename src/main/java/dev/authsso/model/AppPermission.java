package dev.authsso.model;

import java.util.UUID;

public record AppPermission(UUID id, String clientRef, String name, String description) {}
