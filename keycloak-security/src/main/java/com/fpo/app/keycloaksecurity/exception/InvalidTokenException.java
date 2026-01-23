package com.fpo.app.keycloaksecurity.exception;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ResponseStatus;

@ResponseStatus(HttpStatus.UNAUTHORIZED)
public class InvalidTokenException extends SecurityException {

    public InvalidTokenException(String message) {
        super(message, HttpStatus.UNAUTHORIZED.value());
    }

    public InvalidTokenException(String message, Throwable cause) {
        super(message, HttpStatus.UNAUTHORIZED.value(), cause);
    }
}
