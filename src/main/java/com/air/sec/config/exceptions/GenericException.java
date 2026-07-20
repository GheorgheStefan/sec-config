package com.air.sec.config.exceptions;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class GenericException extends RuntimeException {
    private int statusCode;

    public GenericException(String message, int statusCode) {
        super(message);
        this.statusCode = statusCode;
    }
}
