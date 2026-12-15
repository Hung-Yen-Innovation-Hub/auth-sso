package dev.authsso.model;

import java.util.UUID;

public record AppRole(UUID id, String clientRef, String name, String description, boolean isDefault) {}
