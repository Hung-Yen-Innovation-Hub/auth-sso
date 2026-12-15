package dev.authsso.service;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

class ClientUriTest {

  @Test
  void acceptsHttpsLoopbackHttpAndCustomSchemes() {
    assertEquals("https://app.example.com/cb", ClientService.checkUri("https://app.example.com/cb", "x"));
    assertEquals("http://localhost:5173/cb", ClientService.checkUri("http://localhost:5173/cb", "x"));
    assertEquals("http://127.0.0.1:3000/cb", ClientService.checkUri("http://127.0.0.1:3000/cb", "x"));
    assertEquals("com.example.app:/oauth", ClientService.checkUri("com.example.app:/oauth", "x"));
  }

  @Test
  void rejectsUnsafeRedirects() {
    assertThrows(IllegalArgumentException.class, () -> ClientService.checkUri("http://evil.example.com/cb", "x"));
    assertThrows(IllegalArgumentException.class, () -> ClientService.checkUri("https://*.example.com/cb", "x"));
    assertThrows(IllegalArgumentException.class, () -> ClientService.checkUri("https://app.example.com/cb#frag", "x"));
    assertThrows(IllegalArgumentException.class, () -> ClientService.checkUri("/relative", "x"));
    assertThrows(IllegalArgumentException.class, () -> ClientService.checkUri("javascript:alert(1)", "x"));
    assertThrows(IllegalArgumentException.class, () -> ClientService.checkUri("http://localhost.evil.com/cb", "x"));
  }
}
