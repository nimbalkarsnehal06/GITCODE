package com.fpo.app.keycloaksecurity.jwt;


import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.stereotype.Component;



@Component
public class JwtValidator {

    @Value("${keycloak.issuer}")
    private String issuer;

    @Value("${keycloak.jwks-url}")
    private String jwksUrl;

    private JwtDecoder jwtDecoder;

    @PostConstruct
    void init() {
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(jwksUrl).build();

        OAuth2TokenValidator<Jwt> withIssuer =
                JwtValidators.createDefaultWithIssuer(issuer);

        decoder.setJwtValidator(withIssuer);
        this.jwtDecoder = decoder;
    }

    public Jwt validate(String token) {
        return jwtDecoder.decode(token); // returns Spring Jwt
    }
}
