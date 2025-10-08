package com.crud_login.util;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;
import org.springframework.stereotype.Component;

@Component
public class JWTUtil {

    private String secretKey = "UOiEFRxXMPHn8iORB1NtdE7oG3n1SFKpmL4kwoiYf4dKl2MGAhvdvS8c5Ha3Gm8hHGuRStFaTTgwBMCQTtvd2ZlW1R8uJLNHQbyIS9yAH0BiyAcNJ7kXmN3m2AFwB86S";
    private final String superRole = "ADMIN";

    public JWTUtil() {}

    public String generateToken(String role) {
        Map<String, Object> claims = new HashMap<>();
        return Jwts.builder()
                .setClaims(claims)
                .setSubject(role)
                .setIssuedAt(new Date(System.currentTimeMillis()))
                .setExpiration(new Date(System.currentTimeMillis() + 30 * 60 * 1000))
                .signWith(SignatureAlgorithm.HS256, getKey())
                .compact();
    }

    private byte[] getKey() {
        return secretKey.getBytes(); // clave en bytes
    }

    public String extractRole(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    public boolean verifyRole(String jwt, String roleRequest) {
        String role = extractRole(jwt);
        return role != null && (role.equals(roleRequest) || role.equals(superRole));
    }

    private <T> T extractClaim(String token, Function<Claims, T> claimResolver) {
        final Claims claims = extractAllClaims(token);
        return claimResolver.apply(claims);
    }

    private Claims extractAllClaims(String token) {
        return Jwts.parser()
                .setSigningKey(getKey())
                .parseClaimsJws(token)
                .getBody();
    }

    public boolean isTokenExpired(String token) {
        return extractExpiration(token).before(new Date());
    }

    public boolean isTokenValid(String token) {
        try {
            return !isTokenExpired(token);
        } catch (Exception e) {
            return false;
        }
    }

    private Date extractExpiration(String token) {
        return extractClaim(token, Claims::getExpiration);
    }
}


