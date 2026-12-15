package dev.authsso.service;

import dev.authsso.model.AuditEntry;
import dev.authsso.model.Page;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.RowCallbackHandler;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/** Append-only trail of who did what. Never stores passwords or profile values, only what changed. */
@Service
public class AuditService {

  private static final Logger log = LoggerFactory.getLogger(AuditService.class);
  private final JdbcClient jdbc;

  public AuditService(JdbcClient jdbc) {
    this.jdbc = jdbc;
  }

  static final RowMapper<AuditEntry> MAPPER =
      (rs, n) ->
          new AuditEntry(
              rs.getLong("id"),
              rs.getObject("at", java.time.OffsetDateTime.class).toInstant(),
              rs.getString("actor"),
              rs.getString("action"),
              rs.getString("target"),
              rs.getString("detail"),
              rs.getString("ip"));

  public void record(String actor, String action, String target, String detail) {
    try {
      jdbc.sql("INSERT INTO audit_log (actor, action, target, detail, ip) VALUES (?, ?, ?, ?, ?)")
          .param(cut(actor, 100))
          .param(action)
          .param(cut(target, 100))
          .param(cut(detail, 500))
          .param(currentIp())
          .update();
    } catch (RuntimeException e) {
      log.error("could not write audit entry {} {}", action, target, e);
    }
  }

  private static String cut(String s, int max) {
    return s == null ? null : (s.length() > max ? s.substring(0, max) : s);
  }

  private static String currentIp() {
    if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes a) {
      return cut(a.getRequest().getRemoteAddr(), 64);
    }
    return null;
  }

  public List<String> actions() {
    return jdbc.sql("SELECT DISTINCT action FROM audit_log ORDER BY action").query(String.class).list();
  }

  private record Where(String sql, List<Object> params) {}

  private Where where(String action, String text) {
    StringBuilder sb = new StringBuilder(" WHERE 1=1");
    List<Object> p = new ArrayList<>();
    if (action != null && !action.isBlank()) {
      sb.append(" AND action = ?");
      p.add(action);
    }
    if (text != null && !text.isBlank()) {
      sb.append(" AND (lower(coalesce(actor,'')) LIKE ? OR lower(coalesce(target,'')) LIKE ? OR lower(coalesce(detail,'')) LIKE ?)");
      String like = "%" + text.toLowerCase().replace("%", "\\%").replace("_", "\\_") + "%";
      p.add(like);
      p.add(like);
      p.add(like);
    }
    return new Where(sb.toString(), p);
  }

  public Page<AuditEntry> search(String action, String text, int page, int size) {
    Where w = where(action, text);
    Long total = jdbc.sql("SELECT count(*) FROM audit_log" + w.sql()).params(w.params()).query(Long.class).single();
    List<Object> p = new ArrayList<>(w.params());
    p.add(size);
    p.add((long) page * size);
    List<AuditEntry> items =
        jdbc.sql("SELECT * FROM audit_log" + w.sql() + " ORDER BY at DESC, id DESC LIMIT ? OFFSET ?")
            .params(p)
            .query(MAPPER)
            .list();
    return new Page<>(items, total, page, size);
  }

  public List<AuditEntry> recentFor(String target, int limit) {
    return jdbc.sql("SELECT * FROM audit_log WHERE target = ? OR actor = ? ORDER BY at DESC, id DESC LIMIT ?")
        .param(target)
        .param(target)
        .param(limit)
        .query(MAPPER)
        .list();
  }

  /** Streams up to 100k matching rows, newest first, so an export never loads everything in memory. */
  public void export(String action, String text, Consumer<AuditEntry> sink) {
    Where w = where(action, text);
    List<Object> p = new ArrayList<>(w.params());
    jdbc.sql("SELECT * FROM audit_log" + w.sql() + " ORDER BY at DESC, id DESC LIMIT 100000")
        .params(p)
        .query((RowCallbackHandler) rs -> sink.accept(MAPPER.mapRow(rs, 0)));
  }
}
