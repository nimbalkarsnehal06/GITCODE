package com.fpo.app.keycloaksecurity.exception;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ResponseStatus;

@ResponseStatus(HttpStatus.UNAUTHORIZED)
public class TokenExpiredException extends SecurityException {

    public TokenExpiredException(String message) {
        super(message, HttpStatus.UNAUTHORIZED.value());
    }

    public TokenExpiredException(String message, Throwable cause) {
        super(message, HttpStatus.UNAUTHORIZED.value(), cause);
    }
}
