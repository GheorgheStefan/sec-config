package com.air.sec.config.exceptions;

public class ForbiddenException extends GenericException {
    public ForbiddenException(String message) {
        super(message, 403);
    }
}
