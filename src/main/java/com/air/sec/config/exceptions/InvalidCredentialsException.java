package com.air.sec.config.exceptions;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ResponseStatus;

@ResponseStatus(HttpStatus.UNAUTHORIZED)
public class InvalidCredentialsException extends GenericException {

    public InvalidCredentialsException(String message) {
        super(message, 401);
    }
}