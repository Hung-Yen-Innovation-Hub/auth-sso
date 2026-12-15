package dev.authsso.security;

import dev.authsso.model.UserAccount;
import dev.authsso.service.UserService;
import java.util.ArrayList;
import java.util.List;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

/**
 * People sign in with their email, but the authenticated principal is the account's immutable id: that id
 * becomes the token "sub", so changing an email never breaks the apps that stored it. The plain Spring
 * {@link User} is used on purpose: Spring Authorization Server persists the principal as JSON and only
 * allow-listed classes can be read back.
 */
@Service
public class DbUserDetailsService implements UserDetailsService {

  private final UserService users;

  public DbUserDetailsService(UserService users) {
    this.users = users;
  }

  @Override
  public UserDetails loadUserByUsername(String email) throws UsernameNotFoundException {
    UserAccount u = users.findByEmail(email).orElseThrow(() -> new UsernameNotFoundException("unknown account"));
    List<GrantedAuthority> authorities = new ArrayList<>();
    authorities.add(new SimpleGrantedAuthority("ROLE_USER"));
    if (u.superAdmin()) authorities.add(new SimpleGrantedAuthority("ROLE_SUPER_ADMIN"));
    return new User(u.id().toString(), u.passwordHash(), u.active(), true, true, !u.locked(), authorities);
  }
}
