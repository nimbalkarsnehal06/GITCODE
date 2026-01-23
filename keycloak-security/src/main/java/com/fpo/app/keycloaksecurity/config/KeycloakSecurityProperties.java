package com.fpo.app.keycloaksecurity.config;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.List;

@Data
@ConfigurationProperties(prefix = "fpo.security")
public class KeycloakSecurityProperties {

    private boolean enabled = true;
    private Keycloak keycloak = new Keycloak();
    private List<String> excludedUris = new ArrayList<>();

    @Data
    public static class Keycloak {
        private String baseUrl;
        private String defaultRealm;
    }
}
