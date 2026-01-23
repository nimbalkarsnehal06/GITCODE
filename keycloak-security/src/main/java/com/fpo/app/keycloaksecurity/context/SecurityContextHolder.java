package com.fpo.app.keycloaksecurity.context;

import org.springframework.security.oauth2.jwt.Jwt;

import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Holds the security context for the current thread.
 * Provides access to the authenticated user's JWT and derived information.
 */
public final class SecurityContextHolder {

    private static final ThreadLocal<Jwt> CURRENT_USER = new ThreadLocal<>();

    private static final String REALM_ACCESS_CLAIM = "realm_access";
    private static final String ROLES_CLAIM = "roles";
    private static final String PREFERRED_USERNAME = "preferred_username";
    private static final String EMAIL = "email";
    private static final String NAME = "name";

    private SecurityContextHolder() {
    }

    public static void setCurrentUser(Jwt jwt) {
        CURRENT_USER.set(jwt);
    }

    public static Optional<Jwt> getCurrentUser() {
        return Optional.ofNullable(CURRENT_USER.get());
    }

    public static Optional<String> getCurrentUserId() {
        return getCurrentUser().map(Jwt::getSubject);
    }

    public static Optional<String> getCurrentUsername() {
        return getCurrentUser().map(jwt -> jwt.getClaimAsString(PREFERRED_USERNAME));
    }

    public static Optional<String> getCurrentUserEmail() {
        return getCurrentUser().map(jwt -> jwt.getClaimAsString(EMAIL));
    }

    public static Optional<String> getCurrentUserName() {
        return getCurrentUser().map(jwt -> jwt.getClaimAsString(NAME));
    }

    @SuppressWarnings("unchecked")
    public static Set<String> getCurrentUserRoles() {
        return getCurrentUser()
                .map(jwt -> {
                    Map<String, Object> realmAccess = jwt.getClaim(REALM_ACCESS_CLAIM);
                    if (realmAccess != null && realmAccess.containsKey(ROLES_CLAIM)) {
                        List<String> roles = (List<String>) realmAccess.get(ROLES_CLAIM);
                        return roles.stream().collect(Collectors.toSet());
                    }
                    return Collections.<String>emptySet();
                })
                .orElse(Collections.emptySet());
    }

    public static boolean hasRole(String role) {
        return getCurrentUserRoles().contains(role);
    }

    public static boolean hasAnyRole(String... roles) {
        Set<String> userRoles = getCurrentUserRoles();
        for (String role : roles) {
            if (userRoles.contains(role)) {
                return true;
            }
        }
        return false;
    }

    public static <T> Optional<T> getClaim(String claimName, Class<T> claimType) {
        return getCurrentUser().map(jwt -> jwt.getClaim(claimName));
    }

    public static void clear() {
        CURRENT_USER.remove();
    }
}
