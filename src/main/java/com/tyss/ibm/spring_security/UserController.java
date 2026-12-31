package com.tyss.ibm.spring_security;

import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/user")
@RequiredArgsConstructor
public class UserController {  // To populate the users table with username and password directly by the clients by hitting the api instead of running query in the database.

    private final UserRepository userRepository;

    private final PasswordEncoder passwordEncoder;

    private final AuthenticationManager authenticationManager;

    private final JwtService jwtService;


    @PostMapping("/encodePassword")
    public void saveUserWithEncodedPassword(@RequestParam String username,
                                            @RequestParam String password) {

        UserEntity user = new UserEntity();
        user.setUsername(username);
        user.setPassword(passwordEncoder.encode(password));
        user.setActive(true);
        userRepository.save(user);
    }

    @PostMapping("/authenticate")
    public String authenticate(@RequestBody AuthRequest authRequest) {    // This api has to be hit to generate the jwt token and after that in the corresponding api calls we will just keep on passing that token.
                                    // So for the first time we need the credentials , so for that we will create a pojo classs i.e AuthRequest

        // 1. We need to authenticate these credentials
        // 2. If it is a valid user, then only we will generate the token
        // So for this we wil use Authentication Manger

        Authentication authenticate = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(authRequest.getUsername(),
                                                        authRequest.getPassword()));

        if (authenticate.isAuthenticated()) {
            // Generate a token
            return jwtService.generateToken(authRequest.getUsername());
        }
        return null;
    }
}
