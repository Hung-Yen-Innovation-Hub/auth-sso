package dev.authsso.web;

import dev.authsso.service.AuditService;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.PrintWriter;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
public class AdminAuditController {

  private final AuditService audit;

  public AdminAuditController(AuditService audit) {
    this.audit = audit;
  }

  @GetMapping("/admin/audit")
  public String list(@RequestParam(required = false) String action, @RequestParam(required = false) String q,
      @RequestParam(defaultValue = "0") int page, Model model) {
    model.addAttribute("action", action);
    model.addAttribute("q", q);
    model.addAttribute("actions", audit.actions());
    model.addAttribute("result", audit.search(action, q, Math.max(0, page), 50));
    return "admin/audit";
  }

  @GetMapping("/admin/audit/export.csv")
  public void export(@RequestParam(required = false) String action, @RequestParam(required = false) String q, HttpServletResponse res) throws IOException {
    res.setContentType("text/csv; charset=UTF-8");
    res.setHeader("Content-Disposition", "attachment; filename=\"audit.csv\"");
    PrintWriter w = res.getWriter();
    w.println("time,actor,action,target,detail,ip");
    audit.export(action, q, e -> w.println(String.join(",", csv(e.at().toString()), csv(e.actor()), csv(e.action()), csv(e.target()), csv(e.detail()), csv(e.ip()))));
    w.flush();
  }

  /** Quotes a value and neutralises spreadsheet formulas (=, +, -, @) so an exported name cannot run code in Excel. */
  static String csv(String v) {
    if (v == null) return "";
    String s = v;
    if (!s.isEmpty() && "=+-@\t\r".indexOf(s.charAt(0)) >= 0) s = "'" + s;
    return "\"" + s.replace("\"", "\"\"") + "\"";
  }
}
