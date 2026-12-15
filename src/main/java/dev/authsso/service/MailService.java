package dev.authsso.service;

import dev.authsso.config.AuthProperties;
import jakarta.mail.internet.InternetAddress;
import jakarta.mail.internet.MimeMessage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.stereotype.Service;
import org.thymeleaf.TemplateEngine;
import org.thymeleaf.context.Context;

@Service
public class MailService {

  private static final Logger log = LoggerFactory.getLogger(MailService.class);
  private final ObjectProvider<JavaMailSender> sender;
  private final TemplateEngine templates;
  private final AuthProperties props;
  private final String host;

  public MailService(ObjectProvider<JavaMailSender> sender, TemplateEngine templates, AuthProperties props,
      @Value("${spring.mail.host:}") String host) {
    this.sender = sender;
    this.templates = templates;
    this.props = props;
    this.host = host;
  }

  public boolean isEnabled() {
    return host != null && !host.isBlank() && sender.getIfAvailable() != null;
  }

  /** Sends a one-button email. Returns false (and logs) instead of throwing when it cannot be sent. */
  public boolean sendAction(String to, String brand, String subject, String heading, String body, String button, String link, String footer) {
    JavaMailSender s = sender.getIfAvailable();
    if (!isEnabled() || s == null) return false;
    try {
      Context ctx = new Context();
      ctx.setVariable("brand", brand);
      ctx.setVariable("heading", heading);
      ctx.setVariable("body", body);
      ctx.setVariable("button", button);
      ctx.setVariable("link", link);
      ctx.setVariable("footer", footer);
      String html = templates.process("mail/action", ctx);
      MimeMessage m = s.createMimeMessage();
      MimeMessageHelper h = new MimeMessageHelper(m, true, "UTF-8");
      h.setFrom(new InternetAddress(props.mail().from()));
      h.setTo(to);
      h.setSubject(subject);
      h.setText(heading + "\n\n" + body + "\n\n" + button + ": " + link + "\n\n" + footer, html);
      s.send(m);
      return true;
    } catch (Exception e) {
      log.warn("could not send email to {}: {}", to, e.toString());
      return false;
    }
  }
}
