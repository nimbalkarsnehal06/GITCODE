package com.fpo.app.keycloaksecurity.exception;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ResponseStatus;

@ResponseStatus(HttpStatus.UNAUTHORIZED)
public class UnauthorizedAccessException extends SecurityException {

    public UnauthorizedAccessException(String message) {
        super(message, HttpStatus.UNAUTHORIZED.value());
    }

    public UnauthorizedAccessException(String message, Throwable cause) {
        super(message, HttpStatus.UNAUTHORIZED.value(), cause);
    }
}
