package dev.authsso.web;

import dev.authsso.service.ClientService;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

/** Shown only for apps that have "require consent" turned on. */
@Controller
public class ConsentController {

  private static final Map<String, String> DESCRIPTIONS = Map.of(
      "openid", "Confirm who you are",
      "profile", "See your name and profile details",
      "email", "See your email address",
      "phone", "See your phone number",
      "offline_access", "Keep you signed in");

  private final ClientService clients;

  public ConsentController(ClientService clients) {
    this.clients = clients;
  }

  @GetMapping("/oauth2/consent")
  public String consent(@RequestParam(OAuth2ParameterNames.CLIENT_ID) String clientId, @RequestParam(OAuth2ParameterNames.SCOPE) String scope,
      @RequestParam(OAuth2ParameterNames.STATE) String state, Model model) {
    Map<String, String> scopes = new LinkedHashMap<>();
    for (String s : scope.split(" ")) if (!s.isBlank()) scopes.put(s, DESCRIPTIONS.getOrDefault(s, "Access: " + s));
    model.addAttribute("clientId", clientId);
    model.addAttribute("clientName", clients.findByClientId(clientId).map(ClientService.View::name).orElse(clientId));
    model.addAttribute("state", state);
    model.addAttribute("scopes", scopes);
    return "consent";
  }

}
