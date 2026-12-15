package dev.authsso.web;

import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

/** Dev profile only: a tiny in-browser OAuth2/PKCE client to try SSO and inspect the tokens. */
@Controller
@Profile("dev")
public class DevTesterController {
  @GetMapping("/dev/tester")
  public String tester() {
    return "dev-tester";
  }
}
