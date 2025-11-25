package com.spark.lms.apigateway.security;

import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import org.springframework.stereotype.Component;

import java.security.Key;

import javax.crypto.SecretKey;

@Component
public class JwtUtil {

	private final SecretKey key = Keys.hmacShaKeyFor(
	        "MySecretKeyForJWTTokenGenerationNeedsToBeLongEnough".getBytes()
	    );

    public Claims extractClaims(String token) {
        return Jwts.parserBuilder()
                .setSigningKey(key)
                .build()
                .parseClaimsJws(token)
                .getBody();
    }

    public boolean validateToken(String token) {
        try {
            extractClaims(token);
            return true;
        } catch (Exception e) {
            System.out.println("Invalid/Expired Token: " + e.getMessage());
            return false;
        }
    }
}
