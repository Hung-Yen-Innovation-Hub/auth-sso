package dev.authsso.web;

import dev.authsso.security.LoginFailureHandler;
import dev.authsso.service.AccountMailService;
import dev.authsso.service.ClientService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class LoginController {

  private final AccountMailService mail;
  private final ClientService clients;
  private final HttpSessionRequestCache requestCache = new HttpSessionRequestCache();

  private final ObjectProvider<ClientRegistrationRepository> social;

  public LoginController(AccountMailService mail, ClientService clients, ObjectProvider<ClientRegistrationRepository> social) {
    this.mail = mail;
    this.clients = clients;
    this.social = social;
  }

  @GetMapping("/")
  public String root() {
    return "redirect:/account";
  }

  @GetMapping("/login")
  public String login(Authentication auth, HttpServletRequest req, HttpServletResponse res, HttpSession session, Model model) {
    if (auth != null && !(auth instanceof AnonymousAuthenticationToken) && auth.isAuthenticated()) return "redirect:/account";
    if (session.getAttribute(LoginFailureHandler.LOCKED_ATTR) != null) {
      session.removeAttribute(LoginFailureHandler.LOCKED_ATTR);
      model.addAttribute("locked", true);
    }
    // "Sign in to continue to <app>": read the app from the authorize request that sent them here.
    SavedRequest saved = requestCache.getRequest(req, res);
    if (saved != null) {
      String[] ids = saved.getParameterValues("client_id");
      if (ids != null && ids.length == 1) model.addAttribute("appName", clients.findByClientId(ids[0]).map(ClientService.View::name).orElse(null));
    }
    model.addAttribute("mailEnabled", mail.isEnabled());
    List<Map<String, String>> providers = new ArrayList<>();
    ClientRegistrationRepository repo = social.getIfAvailable();
    if (repo instanceof Iterable<?> regs) {
      for (Object o : regs) {
        ClientRegistration r = (ClientRegistration) o;
        providers.add(Map.of("id", r.getRegistrationId(), "name", r.getClientName(), "url", "/oauth2/authorization/" + r.getRegistrationId()));
      }
    }
    model.addAttribute("socialProviders", providers);
    return "login";
  }
}
