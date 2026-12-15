package dev.authsso.web;

import dev.authsso.config.BrandingProperties;
import dev.authsso.model.UserAccount;
import dev.authsso.service.UserService;
import jakarta.servlet.http.HttpServletRequest;
import java.net.URI;
import java.util.UUID;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@ControllerAdvice
public class GlobalModel {

  private final BrandingProperties brand;
  private final UserService users;

  public GlobalModel(BrandingProperties brand, UserService users) {
    this.brand = brand;
    this.users = users;
  }

  @ModelAttribute("brand")
  public BrandingProperties brand() {
    return brand;
  }

  /** The signed-in person (null on public pages). */
  @ModelAttribute("me")
  public UserAccount me(Authentication auth) {
    if (auth == null) return null;
    try {
      return users.findById(UUID.fromString(auth.getName())).orElse(null);
    } catch (IllegalArgumentException e) {
      return null;
    }
  }

  /** A rejected input (bad name, taken email...) goes back to the page it came from with a message. */
  @ExceptionHandler(IllegalArgumentException.class)
  public String badInput(IllegalArgumentException e, HttpServletRequest req, RedirectAttributes ra) {
    ra.addFlashAttribute("error", e.getMessage());
    String back = "/account";
    String ref = req.getHeader("Referer");
    if (ref != null) {
      try {
        URI u = URI.create(ref);
        if (u.getHost() != null && u.getHost().equalsIgnoreCase(req.getServerName()) && u.getPath() != null && u.getPath().startsWith("/")) {
          back = u.getPath() + (u.getQuery() != null ? "?" + u.getQuery() : "");
        }
      } catch (IllegalArgumentException ignored) {
      }
    }
    return "redirect:" + back;
  }
}
