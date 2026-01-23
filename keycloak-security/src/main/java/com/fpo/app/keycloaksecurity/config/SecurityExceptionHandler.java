package com.fpo.app.keycloaksecurity.config;

import com.fpo.app.keycloaksecurity.exception.InvalidTokenException;
import com.fpo.app.keycloaksecurity.exception.RealmExtractionException;
import com.fpo.app.keycloaksecurity.exception.SecurityException;
import com.fpo.app.keycloaksecurity.exception.TokenExpiredException;
import com.fpo.app.keycloaksecurity.exception.UnauthorizedAccessException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.net.URI;
import java.time.Instant;

@RestControllerAdvice
@Order(Ordered.HIGHEST_PRECEDENCE)
@Slf4j
public class SecurityExceptionHandler {

    private static final String SECURITY_ERROR_TYPE = "https://fpo.app/errors/security";

    @ExceptionHandler(UnauthorizedAccessException.class)
    public ProblemDetail handleUnauthorizedAccess(UnauthorizedAccessException ex) {
        log.warn("Unauthorized access attempt: {}", ex.getMessage());
        return createProblemDetail(HttpStatus.UNAUTHORIZED, ex.getMessage(), "unauthorized");
    }

    @ExceptionHandler(TokenExpiredException.class)
    public ProblemDetail handleTokenExpired(TokenExpiredException ex) {
        log.warn("Token expired: {}", ex.getMessage());
        return createProblemDetail(HttpStatus.UNAUTHORIZED, ex.getMessage(), "token_expired");
    }

    @ExceptionHandler(InvalidTokenException.class)
    public ProblemDetail handleInvalidToken(InvalidTokenException ex) {
        log.warn("Invalid token: {}", ex.getMessage());
        return createProblemDetail(HttpStatus.UNAUTHORIZED, ex.getMessage(), "invalid_token");
    }

    @ExceptionHandler(RealmExtractionException.class)
    public ProblemDetail handleRealmExtraction(RealmExtractionException ex) {
        log.error("Realm extraction failed: {}", ex.getMessage());
        return createProblemDetail(HttpStatus.BAD_REQUEST, ex.getMessage(), "realm_extraction_failed");
    }

    @ExceptionHandler(SecurityException.class)
    public ProblemDetail handleSecurityException(SecurityException ex) {
        log.error("Security exception: {}", ex.getMessage());
        HttpStatus status = HttpStatus.resolve(ex.getStatusCode());
        if (status == null) {
            status = HttpStatus.INTERNAL_SERVER_ERROR;
        }
        return createProblemDetail(status, ex.getMessage(), "security_error");
    }

    private ProblemDetail createProblemDetail(HttpStatus status, String detail, String errorCode) {
        ProblemDetail problemDetail = ProblemDetail.forStatusAndDetail(status, detail);
        problemDetail.setType(URI.create(SECURITY_ERROR_TYPE + "/" + errorCode));
        problemDetail.setTitle(status.getReasonPhrase());
        problemDetail.setProperty("errorCode", errorCode);
        problemDetail.setProperty("timestamp", Instant.now().toString());
        return problemDetail;
    }
}
