package com.fpo.app.keycloaksecurity.exception;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ResponseStatus;

@ResponseStatus(HttpStatus.BAD_REQUEST)
public class RealmExtractionException extends SecurityException {

    public RealmExtractionException(String message) {
        super(message, HttpStatus.BAD_REQUEST.value());
    }

    public RealmExtractionException(String message, Throwable cause) {
        super(message, HttpStatus.BAD_REQUEST.value(), cause);
    }
}
