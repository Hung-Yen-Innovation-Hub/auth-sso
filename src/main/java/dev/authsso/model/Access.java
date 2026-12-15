package dev.authsso.model;

import java.util.Set;

/** What a user may do in one app: the role names and the union of those roles' permissions. */
public record Access(Set<String> roles, Set<String> permissions) {}
