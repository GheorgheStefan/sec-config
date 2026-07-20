package com.air.sec.config;

import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;

import java.time.Instant;
import java.util.Collection;
import java.util.List;

@Slf4j
public class AuthTokenGateway {

    private final JwtEncoder jwtEncoder;
    private static final long JWT_EXPIRATION_TIME = 360000;

    public AuthTokenGateway(JwtEncoder jwtEncoder, long expirationMillis) {
        this.jwtEncoder = jwtEncoder;
    }

    public String generateAccessToken(String subject, String role) {
        Instant now = Instant.now();
        Instant expiresAt = now.plusMillis(JWT_EXPIRATION_TIME);

        JwtClaimsSet claims = JwtClaimsSet.builder()
                .subject(subject)
                .issuedAt(now)
                .expiresAt(expiresAt)
                .claim("roles", List.of(role))
                .build();

        JwsHeader jwsHeader = JwsHeader.with(MacAlgorithm.HS256).build();

        return jwtEncoder.encode(
                JwtEncoderParameters.from(jwsHeader, claims)
        ).getTokenValue();
    }
}
