package dev.authsso.web;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import org.springframework.stereotype.Component;

/** Template helper: ${@fmt.dt(instant)}. The browser rewrites <time class="lt"> into the viewer's local time. */
@Component("fmt")
public class Fmt {
  private static final DateTimeFormatter F = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm 'UTC'").withZone(ZoneOffset.UTC);

  public String dt(Instant i) {
    return i == null ? "—" : F.format(i);
  }

  public String iso(Instant i) {
    return i == null ? "" : i.toString();
  }
}
