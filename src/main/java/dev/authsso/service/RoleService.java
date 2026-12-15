package dev.authsso.service;

import dev.authsso.model.Access;
import dev.authsso.model.AppPermission;
import dev.authsso.model.AppRole;
import java.util.*;
import java.util.regex.Pattern;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Roles and permissions are defined per app (OAuth client); users are assigned roles; tokens carry the result. */
@Service
public class RoleService {

  static final Pattern NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9:_.\\-/]{0,99}");
  private final JdbcClient jdbc;

  public RoleService(JdbcClient jdbc) {
    this.jdbc = jdbc;
  }

  private static AppRole role(java.sql.ResultSet rs, int i) throws java.sql.SQLException {
    return new AppRole(rs.getObject("id", UUID.class), rs.getString("registered_client_id"), rs.getString("name"), rs.getString("description"), rs.getBoolean("is_default"));
  }

  private static AppPermission perm(java.sql.ResultSet rs, int i) throws java.sql.SQLException {
    return new AppPermission(rs.getObject("id", UUID.class), rs.getString("registered_client_id"), rs.getString("name"), rs.getString("description"));
  }

  private static String blank(String s) {
    return s == null || s.isBlank() ? null : s.trim();
  }

  public List<AppPermission> permissions(String clientRef) {
    return jdbc.sql("SELECT * FROM app_permission WHERE registered_client_id=? ORDER BY name").param(clientRef).query(RoleService::perm).list();
  }

  public List<AppRole> roles(String clientRef) {
    return jdbc.sql("SELECT * FROM app_role WHERE registered_client_id=? ORDER BY name").param(clientRef).query(RoleService::role).list();
  }

  public Map<UUID, Set<UUID>> rolePermissions(String clientRef) {
    Map<UUID, Set<UUID>> m = new HashMap<>();
    jdbc.sql("SELECT rp.role_id, rp.permission_id FROM app_role_permission rp JOIN app_role r ON r.id = rp.role_id WHERE r.registered_client_id=?")
        .param(clientRef)
        .query((rs, i) -> {
          m.computeIfAbsent(rs.getObject(1, UUID.class), k -> new HashSet<>()).add(rs.getObject(2, UUID.class));
          return null;
        })
        .list();
    return m;
  }

  public Map<UUID, Long> memberCounts(String clientRef) {
    Map<UUID, Long> m = new HashMap<>();
    jdbc.sql("SELECT ur.role_id, count(*) FROM user_app_role ur JOIN app_role r ON r.id = ur.role_id WHERE r.registered_client_id=? GROUP BY ur.role_id")
        .param(clientRef)
        .query((rs, i) -> m.put(rs.getObject(1, UUID.class), rs.getLong(2)))
        .list();
    return m;
  }

  private static void checkName(String name, String what) {
    if (name == null || !NAME.matcher(name.trim()).matches()) {
      throw new IllegalArgumentException(what + " name must be 1-100 characters: letters, digits and : _ . - /");
    }
  }

  public void addPermission(String clientRef, String name, String description) {
    checkName(name, "Permission");
    try {
      jdbc.sql("INSERT INTO app_permission (registered_client_id, name, description) VALUES (?,?,?)").param(clientRef).param(name.trim()).param(blank(description)).update();
    } catch (org.springframework.dao.DuplicateKeyException e) {
      throw new IllegalArgumentException("Permission '" + name.trim() + "' already exists.");
    }
  }

  public void deletePermission(String clientRef, UUID id) {
    jdbc.sql("DELETE FROM app_permission WHERE id=? AND registered_client_id=?").param(id).param(clientRef).update();
  }

  public void addRole(String clientRef, String name, String description, boolean isDefault) {
    checkName(name, "Role");
    try {
      jdbc.sql("INSERT INTO app_role (registered_client_id, name, description, is_default) VALUES (?,?,?,?)").param(clientRef).param(name.trim()).param(blank(description)).param(isDefault).update();
    } catch (org.springframework.dao.DuplicateKeyException e) {
      throw new IllegalArgumentException("Role '" + name.trim() + "' already exists.");
    }
  }

  @Transactional
  public void updateRole(String clientRef, UUID roleId, String description, boolean isDefault, Collection<UUID> permissionIds) {
    int n = jdbc.sql("UPDATE app_role SET description=?, is_default=? WHERE id=? AND registered_client_id=?").param(blank(description)).param(isDefault).param(roleId).param(clientRef).update();
    if (n == 0) throw new IllegalArgumentException("Unknown role.");
    jdbc.sql("DELETE FROM app_role_permission WHERE role_id=?").param(roleId).update();
    for (UUID pid : new HashSet<>(permissionIds == null ? List.of() : permissionIds)) {
      // only permissions of the same app can be attached
      jdbc.sql("INSERT INTO app_role_permission (role_id, permission_id) SELECT ?, id FROM app_permission WHERE id=? AND registered_client_id=?")
          .param(roleId).param(pid).param(clientRef).update();
    }
  }

  public void deleteRole(String clientRef, UUID roleId) {
    jdbc.sql("DELETE FROM app_role WHERE id=? AND registered_client_id=?").param(roleId).param(clientRef).update();
  }

  public Set<UUID> userRoleIds(UUID userId) {
    return new HashSet<>(jdbc.sql("SELECT role_id FROM user_app_role WHERE user_id=?").param(userId).query(UUID.class).list());
  }

  @Transactional
  public void setUserRoles(UUID userId, Collection<UUID> roleIds) {
    jdbc.sql("DELETE FROM user_app_role WHERE user_id=?").param(userId).update();
    for (UUID rid : new HashSet<>(roleIds == null ? List.of() : roleIds)) {
      jdbc.sql("INSERT INTO user_app_role (user_id, role_id) SELECT ?, id FROM app_role WHERE id=?").param(userId).param(rid).update();
    }
  }

  public void assign(UUID userId, UUID roleId) {
    jdbc.sql("INSERT INTO user_app_role (user_id, role_id) VALUES (?,?) ON CONFLICT DO NOTHING").param(userId).param(roleId).update();
  }

  /** Roles (assigned + the app's default roles) and their permissions for one user in one app. */
  public Access resolve(String clientRef, UUID userId) {
    List<UUID> roleIds = new ArrayList<>();
    Set<String> roles = new TreeSet<>();
    jdbc.sql(
            """
            SELECT r.id, r.name FROM app_role r
            LEFT JOIN user_app_role ur ON ur.role_id = r.id AND ur.user_id = ?
            WHERE r.registered_client_id = ? AND (ur.user_id IS NOT NULL OR r.is_default)
            """)
        .param(userId).param(clientRef)
        .query((rs, i) -> { roleIds.add(rs.getObject(1, UUID.class)); roles.add(rs.getString(2)); return null; })
        .list();
    Set<String> perms = new TreeSet<>();
    if (!roleIds.isEmpty()) {
      perms.addAll(
          jdbc.sql("SELECT DISTINCT p.name FROM app_role_permission rp JOIN app_permission p ON p.id = rp.permission_id WHERE rp.role_id IN (:ids)")
              .param("ids", roleIds)
              .query(String.class)
              .list());
    }
    return new Access(roles, perms);
  }
}
