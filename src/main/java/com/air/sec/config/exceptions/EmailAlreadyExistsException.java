package com.air.sec.config.exceptions;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ResponseStatus;

@ResponseStatus(HttpStatus.CONFLICT)
public class EmailAlreadyExistsException extends GenericException {
    public EmailAlreadyExistsException(String message) {
        super(message, 409);
    }
}
