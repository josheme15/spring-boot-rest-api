package com.crud_login.controller;

import com.crud_login.dto.LoginRequest;
import com.crud_login.dto.LoginResponse;
import com.crud_login.dto.UserRequest;
import com.crud_login.dto.UserResponse;
import com.crud_login.services.UserService;
import com.crud_login.util.JWTUtil;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
public class UserController {
    @Autowired
    private UserService userService;

    private final JWTUtil jwtUtil = new JWTUtil();

    @PostMapping("/login")
    public ResponseEntity login(@RequestBody LoginRequest loginRequest) {
        try {
            LoginResponse loginResponse;
            loginResponse = this.userService.login(loginRequest);

            return ResponseEntity.ok(loginResponse);
        } catch (Exception e) {
            return ResponseEntity.badRequest().body("Error en el login: " + e.getMessage());
        }
    }

    @PostMapping("/create")
    public ResponseEntity create(@RequestBody UserRequest userRequest, @RequestHeader("Authorization") String jwt) {
        try {
            if (!this.jwtUtil.isTokenValid(jwt)) {
                return ResponseEntity.badRequest().body("JWT no válido");
            }

            if (!this.jwtUtil.verifyRole(jwt, "SUPER")) {
                return ResponseEntity.badRequest().body("Su rol no cumple con los requisitos");
            }

            UserResponse userResponse;
            userResponse = this.userService.create(userRequest);
            return ResponseEntity.ok(userResponse);
        } catch (Exception e) {
            return ResponseEntity.badRequest().body("Error en la creación del usuario: " + e.getMessage());
        }
    }
}
