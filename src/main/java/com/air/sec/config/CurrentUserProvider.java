package com.air.sec.config;

import com.air.sec.config.exceptions.ForbiddenException;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.Optional;

public class CurrentUserProvider {

    public String getCurrentUserSubject() {
        return getCurrentUserSubjectOptional()
                .orElseThrow(() -> new ForbiddenException("User is not authenticated"));
    }

    public Optional<String> getCurrentUserSubjectOptional() {
        Authentication authentication = getAuthentication();

        if (authentication.getPrincipal() instanceof Jwt jwt) {
            return Optional.ofNullable(jwt.getSubject());
        }

        return Optional.ofNullable(authentication.getName());
    }

    public Jwt getCurrentJwt() {
        Authentication authentication = getAuthentication();

        if (authentication.getPrincipal() instanceof Jwt jwt) {
            return jwt;
        }

        throw new ForbiddenException("Authenticated principal is not a JWT");
    }

    private Authentication getAuthentication() {
        Authentication authentication = SecurityContextHolder
                .getContext()
                .getAuthentication();

        if (authentication == null
                || !authentication.isAuthenticated()
                || authentication instanceof AnonymousAuthenticationToken) {
            throw new ForbiddenException("User is not authenticated");
        }

        return authentication;
    }
}
