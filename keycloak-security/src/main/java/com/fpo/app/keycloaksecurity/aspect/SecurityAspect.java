package com.fpo.app.keycloaksecurity.aspect;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fpo.app.keycloaksecurity.annotation.Securable;
import com.fpo.app.keycloaksecurity.context.SecurityContextHolder;
import com.fpo.app.keycloaksecurity.exception.InvalidTokenException;
import com.fpo.app.keycloaksecurity.exception.RealmExtractionException;
import com.fpo.app.keycloaksecurity.exception.TokenExpiredException;
import com.fpo.app.keycloaksecurity.exception.UnauthorizedAccessException;

import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.aspectj.lang.JoinPoint;
import org.aspectj.lang.annotation.Aspect;
import org.aspectj.lang.annotation.Before;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

/**
 * AOP Aspect for JWT token validation and role-based security.
 * Intercepts methods/classes annotated with @Securable and validates the JWT token.
 */
@Aspect
@Component
@Slf4j
public class SecurityAspect {

    private static final String AUTHORIZATION_HEADER = "Authorization";
    private static final String BEARER_PREFIX = "Bearer ";
    private static final String EXPIRED_KEYWORD = "expired";
    private static final String PROTOCOL_OPENID_CONNECT_CERTS = "/protocol/openid-connect/certs";
    private static final String ISS_CLAIM = "iss";
    private static final String REALM_ACCESS_CLAIM = "realm_access";
    private static final String ROLES_CLAIM = "roles";
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    @Value("${fpo.security.keycloak.base-url}")
    private String keycloakBaseUrl;

    @Value("${fpo.security.excluded-uris:}")
    private String excludedUrisProperty;

    private final Map<String, JwtDecoder> decoderCache = new ConcurrentHashMap<>();

    private List<String> getExcludedUris() {
        if (excludedUrisProperty == null || excludedUrisProperty.isBlank()) {
            return Collections.emptyList();
        }
        return Arrays.stream(excludedUrisProperty.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toList();
    }

    /**
     * Intercepts classes annotated with @Securable
     */
    @Before("@within(securable)")
    public void validateTokenForClass(JoinPoint joinPoint, Securable securable) {
        validateToken(joinPoint, securable);
    }

    /**
     * Intercepts methods annotated with @Securable
     */
    @Before("@annotation(securable)")
    public void validateTokenForMethod(JoinPoint joinPoint, Securable securable) {
        validateToken(joinPoint, securable);
    }

    private void validateToken(JoinPoint joinPoint, Securable securable) {
        HttpServletRequest request = getCurrentHttpRequest();
        if (request == null) {
            log.warn("No HTTP request context available");
            throw new UnauthorizedAccessException("No request context available");
        }

        String requestUri = request.getRequestURI();
        log.debug("Validating token for URI: {}", requestUri);

        // Check if URI is excluded
        if (isUriExcluded(requestUri)) {
            log.debug("URI {} is excluded from authentication", requestUri);
            return;
        }

        // Extract and validate token
        String token = extractToken(request);
        Jwt jwt = decodeAndValidateToken(token);

        // Check expiration
        if (jwt.getExpiresAt() != null && jwt.getExpiresAt().isBefore(Instant.now())) {
            throw new TokenExpiredException("Token has expired");
        }

        // Validate roles if specified
        String[] requiredRoles = securable.roles();
        if (requiredRoles.length > 0) {
            validateRoles(jwt, requiredRoles);
        }

        // Set security context for downstream use
        SecurityContextHolder.setCurrentUser(jwt);
        request.setAttribute("jwt", jwt);
        request.setAttribute("userId", jwt.getSubject());

        log.debug("Token validation successful for user: {}", jwt.getSubject());
    }

    private HttpServletRequest getCurrentHttpRequest() {
        ServletRequestAttributes attributes = (ServletRequestAttributes) RequestContextHolder.getRequestAttributes();
        return attributes != null ? attributes.getRequest() : null;
    }

    private boolean isUriExcluded(String requestUri) {
        return getExcludedUris().stream().anyMatch(requestUri::contains);
    }

    private String extractToken(HttpServletRequest request) {
        String authHeader = request.getHeader(AUTHORIZATION_HEADER);

        if (authHeader == null || authHeader.isBlank()) {
            log.error("Authorization header is missing");
            throw new UnauthorizedAccessException("Authorization header is required");
        }

        if (!authHeader.startsWith(BEARER_PREFIX)) {
            log.error("Authorization header does not start with Bearer");
            throw new UnauthorizedAccessException("Invalid authorization header format");
        }

        return authHeader.substring(BEARER_PREFIX.length());
    }

    private Jwt decodeAndValidateToken(String token) {
        try {
            String realm = extractRealmFromToken(token);
            log.debug("Extracted realm: {}", realm);

            JwtDecoder jwtDecoder = decoderCache.computeIfAbsent(realm, this::createJwtDecoder);
            return jwtDecoder.decode(token);

        } catch (JwtException e) {
            if (e.getMessage() != null && e.getMessage().toLowerCase().contains(EXPIRED_KEYWORD)) {
                throw new TokenExpiredException("Token has expired");
            }
            log.error("Invalid token: {}", e.getMessage());
            throw new InvalidTokenException("Invalid token: " + e.getMessage());
        }
    }

    private JwtDecoder createJwtDecoder(String realm) {
        String jwkSetUri = keycloakBaseUrl + realm + PROTOCOL_OPENID_CONNECT_CERTS;
        log.debug("Creating JwtDecoder for realm: {}, JWKS URI: {}", realm, jwkSetUri);
        return NimbusJwtDecoder.withJwkSetUri(jwkSetUri).build();
    }

    private String extractRealmFromToken(String token) {
        try {
            String[] parts = token.split("\\.");
            if (parts.length < 2) {
                throw new RealmExtractionException("Invalid JWT structure - expected 3 parts");
            }

            String payloadJson = new String(Base64.getUrlDecoder().decode(parts[1]));
            JsonNode payload = OBJECT_MAPPER.readTree(payloadJson);

            if (!payload.has(ISS_CLAIM)) {
                throw new RealmExtractionException("Missing issuer (iss) claim in token");
            }

            String issuer = payload.get(ISS_CLAIM).asText();
            int lastSlashIndex = issuer.lastIndexOf('/');
            if (lastSlashIndex == -1 || lastSlashIndex == issuer.length() - 1) {
                throw new RealmExtractionException("Invalid issuer format: " + issuer);
            }

            return issuer.substring(lastSlashIndex + 1);

        } catch (RealmExtractionException e) {
            throw e;
        } catch (Exception e) {
            throw new RealmExtractionException("Failed to extract realm from token", e);
        }
    }

    private void validateRoles(Jwt jwt, String[] requiredRoles) {
        Set<String> userRoles = extractRolesFromJwt(jwt);

        boolean hasRequiredRole = Arrays.stream(requiredRoles)
                .anyMatch(userRoles::contains);

        if (!hasRequiredRole) {
            log.warn("User {} does not have required roles. Required: {}, Has: {}",
                    jwt.getSubject(), Arrays.toString(requiredRoles), userRoles);
            throw new UnauthorizedAccessException("Insufficient permissions. Required roles: " +
                    Arrays.toString(requiredRoles));
        }

        log.debug("Role validation successful. User has roles: {}", userRoles);
    }

    @SuppressWarnings("unchecked")
    private Set<String> extractRolesFromJwt(Jwt jwt) {
        try {
            Map<String, Object> realmAccess = jwt.getClaim(REALM_ACCESS_CLAIM);
            if (realmAccess != null && realmAccess.containsKey(ROLES_CLAIM)) {
                List<String> roles = (List<String>) realmAccess.get(ROLES_CLAIM);
                return roles.stream().collect(Collectors.toSet());
            }
        } catch (Exception e) {
            log.warn("Failed to extract roles from JWT: {}", e.getMessage());
        }
        return Collections.emptySet();
    }
}
