package dev.authsso.config;

import dev.authsso.security.LoginFailureHandler;
import dev.authsso.security.LoginSuccessHandler;
import dev.authsso.service.UserService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.UUID;
import dev.authsso.security.SelectAccountFilter;
import dev.authsso.security.SocialLoginFailureHandler;
import dev.authsso.security.SocialLoginSuccessHandler;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.web.filter.OncePerRequestFilter;

@Configuration
@EnableScheduling
public class WebSecurityConfig {

  @Bean
  public PasswordEncoder passwordEncoder() {
    return PasswordEncoderFactories.createDelegatingPasswordEncoder(); // {bcrypt}... values
  }

  @Bean
  @Order(2)
  public SecurityFilterChain defaultChain(HttpSecurity http, LoginSuccessHandler success, LoginFailureHandler failure, UserService users,
      ObjectProvider<ClientRegistrationRepository> social, SocialLoginSuccessHandler socialSuccess, SocialLoginFailureHandler socialFailure) throws Exception {
    http.authorizeHttpRequests(a -> a
            .requestMatchers("/assets/**", "/favicon.ico", "/error", "/login", "/mfa", "/activate", "/forgot-password",
                "/reset-password", "/actuator/health", "/actuator/health/**", "/dev/**", "/oauth2/authorization/**", "/login/oauth2/code/**")
            .permitAll()
            .requestMatchers("/admin/**").hasRole("SUPER_ADMIN")
            .anyRequest().authenticated())
        .formLogin(f -> f.loginPage("/login").successHandler(success).failureHandler(failure))
        .logout(l -> l.logoutSuccessUrl("/login?logout"))
        .addFilterAfter(new ActiveAccountFilter(users), AnonymousAuthenticationFilter.class);
    ClientRegistrationRepository providers = social.getIfAvailable();
    if (providers != null) { // "Continue with Google" is configured
      http.oauth2Login(o -> o.loginPage("/login")
          .authorizationEndpoint(e -> e.authorizationRequestResolver(SelectAccountFilter.resolver(providers)))
          .successHandler(socialSuccess).failureHandler(socialFailure));
    }
    return http.build();
  }

  /**
   * A signed-in browser session outlives changes made by an admin. For the account and admin pages, re-check on every
   * request that the account is still active (and still an admin for /admin), otherwise end the session.
   */
  static class ActiveAccountFilter extends OncePerRequestFilter {
    private final UserService users;

    ActiveAccountFilter(UserService users) {
      this.users = users;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest r) {
      String p = r.getServletPath();
      return !(p.startsWith("/admin") || p.startsWith("/account") || p.startsWith("/oauth2/consent"));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, jakarta.servlet.FilterChain chain)
        throws jakarta.servlet.ServletException, IOException {
      Authentication a = SecurityContextHolder.getContext().getAuthentication();
      if (a != null && a.isAuthenticated() && !"anonymousUser".equals(a.getPrincipal())) {
        boolean active = false, admin = false;
        try {
          var u = users.findById(UUID.fromString(a.getName()));
          active = u.isPresent() && u.get().active();
          admin = active && u.get().superAdmin();
        } catch (IllegalArgumentException ignored) {
        }
        if (!active) { // deactivated or deleted since sign-in: end the browser session
          new org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler().logout(req, res, a);
          res.sendRedirect(req.getContextPath() + "/login");
          return;
        }
        if (req.getServletPath().startsWith("/admin") && !admin) { // never an admin, or demoted since sign-in
          res.sendError(HttpServletResponse.SC_FORBIDDEN);
          return;
        }
      }
      chain.doFilter(req, res);
    }
  }
}
