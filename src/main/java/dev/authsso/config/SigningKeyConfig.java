package dev.authsso.config;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.UUID;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;

/** The RSA key that signs tokens: generated on first start, then loaded from the database. */
@Configuration
public class SigningKeyConfig {

  @Bean
  public JWKSource<SecurityContext> jwkSource(JdbcClient jdbc, SecretCipher cipher) throws Exception {
    var row =
        jdbc.sql("SELECT kid, private_enc, public_x509 FROM signing_key ORDER BY created_at DESC LIMIT 1")
            .query((rs, i) -> new String[] {rs.getString(1), rs.getString(2), rs.getString(3)})
            .optional();
    RSAKey rsa;
    KeyFactory kf = KeyFactory.getInstance("RSA");
    if (row.isPresent()) {
      String[] r = row.get();
      byte[] priv = Base64.getDecoder().decode(cipher.decrypt(r[1], "signing-key:" + r[0]));
      byte[] pub = Base64.getDecoder().decode(r[2]);
      rsa =
          new RSAKey.Builder((RSAPublicKey) kf.generatePublic(new X509EncodedKeySpec(pub)))
              .privateKey((RSAPrivateKey) kf.generatePrivate(new PKCS8EncodedKeySpec(priv)))
              .keyID(r[0])
              .build();
    } else {
      KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
      gen.initialize(2048);
      KeyPair kp = gen.generateKeyPair();
      String kid = UUID.randomUUID().toString();
      jdbc.sql("INSERT INTO signing_key (kid, private_enc, public_x509) VALUES (?, ?, ?)")
          .param(kid)
          .param(cipher.encrypt(Base64.getEncoder().encodeToString(kp.getPrivate().getEncoded()), "signing-key:" + kid))
          .param(Base64.getEncoder().encodeToString(kp.getPublic().getEncoded()))
          .update();
      rsa = new RSAKey.Builder((RSAPublicKey) kp.getPublic()).privateKey(kp.getPrivate()).keyID(kid).build();
    }
    return new ImmutableJWKSet<>(new JWKSet(rsa));
  }

  @Bean
  public JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource) {
    return OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource);
  }
}
