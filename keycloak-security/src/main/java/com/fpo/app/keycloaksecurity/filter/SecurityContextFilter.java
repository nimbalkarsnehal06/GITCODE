package com.fpo.app.keycloaksecurity.filter;

import com.fpo.app.keycloaksecurity.context.SecurityContextHolder;
import com.fpo.app.keycloaksecurity.jwt.JwtValidator;
import com.nimbusds.jwt.JWTClaimsSet;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;

import java.io.IOException;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
@RequiredArgsConstructor
public class SecurityContextFilter implements Filter {

    private final JwtValidator jwtValidator;
    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        try {
            HttpServletRequest httpRequest = (HttpServletRequest) request;
            String auth = httpRequest.getHeader("Authorization");

            if (auth != null && auth.startsWith("Bearer ")) {
                String token = auth.substring(7);

                Jwt jwt = jwtValidator.validate(token);

                SecurityContextHolder.setCurrentUser(jwt);
            }
            chain.doFilter(request, response);

        } catch (Exception e) {
            throw new RuntimeException(e);
        } finally {
            SecurityContextHolder.clear();
        }
    }
}
