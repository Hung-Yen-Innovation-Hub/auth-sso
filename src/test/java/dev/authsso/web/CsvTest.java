package dev.authsso.web;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

class CsvTest {
  @Test
  void quotesAndNeutralisesFormulas() {
    assertEquals("\"plain\"", AdminAuditController.csv("plain"));
    assertEquals("\"say \"\"hi\"\"\"", AdminAuditController.csv("say \"hi\""));
    assertEquals("\"'=HYPERLINK(\"\"http://x\"\")\"", AdminAuditController.csv("=HYPERLINK(\"http://x\")"));
    assertEquals("\"'+1\"", AdminAuditController.csv("+1"));
    assertEquals("\"'@SUM(A1)\"", AdminAuditController.csv("@SUM(A1)"));
    assertEquals("", AdminAuditController.csv(null));
  }
}
