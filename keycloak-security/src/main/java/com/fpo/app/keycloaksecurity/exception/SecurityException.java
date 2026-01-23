package com.fpo.app.keycloaksecurity.exception;

import lombok.Getter;

@Getter
public abstract class SecurityException extends RuntimeException {

    private final int statusCode;
    private final long timestamp;

    protected SecurityException(String message, int statusCode) {
        super(message);
        this.statusCode = statusCode;
        this.timestamp = System.currentTimeMillis();
    }

    protected SecurityException(String message, int statusCode, Throwable cause) {
        super(message, cause);
        this.statusCode = statusCode;
        this.timestamp = System.currentTimeMillis();
    }
}
