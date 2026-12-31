package com.tyss.ibm.spring_security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.security.Key;
import java.util.Date;
import java.util.HashMap;

@Service
public class JwtService { // Since JWT is not a part of SpringSecurity, I'll have to create my own JwtService class

    // Now here, I'll have to write all the logics on my own
    // 1. Logic to generate the token
    // 2. Logic to validate the token

    public static final String SECRET = "MySuperSecretKey12345#129vs1299x9191qu29snsn";

    public String generateToken(String username) {
        return Jwts.builder()
                .subject(username)
                .issuedAt(new Date())
                .expiration(new Date(System.currentTimeMillis() + 1000 * 60 * 30))
                .claims(new HashMap<>())
                .signWith(getSignedKey())  //.signWith(getSignedKey(), SignatureAlgorithm.HS256) {this the old one}
                .compact();

    }

    private Key getSignedKey() {
        return Keys.hmacShaKeyFor(SECRET.getBytes());
    }


    // Since we need to authenticate the jwt logic with the spring security->
    // So, now we will add the logic to validate our token
    // So, for validating, we need to verify the signature and we need to check the token expiry i.e whether the token is expired or not.
    public Claims verifySignatureAndExtractAllClaims(String token) {
        return Jwts.parser()
                .verifyWith((SecretKey) getSignedKey())
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    public String extractUsername(String token) {
        return verifySignatureAndExtractAllClaims(token).getSubject();
    }

    public Date getExpiration(String token) {
        return verifySignatureAndExtractAllClaims(token).getExpiration();
    }

    public boolean isTokenExpired(String token) {
        return getExpiration(token).before(new Date());
    }
}
