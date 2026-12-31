package com.tyss.ibm.spring_security;

import io.jsonwebtoken.Claims;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.ArrayList;

@Component
public class JwtFilter extends OncePerRequestFilter {  // All the methods are present in JwtService, so we need to call those methods from this JwtFilter.

    @Autowired
    private JwtService jwtService;                                                    // In the basic Auth when we added the spring security dependencies, it gave us a chain of filters and in every api call, the authentication takes place through those filters.
                                                        // So, here also, somehow I need to create JwtFilter and add that filter in the security filter chain but it should be before the basic authentication.
    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {


        String authHeader = request.getHeader("Authorization");
        String token = null;
        if (authHeader != null && authHeader.startsWith("Bearer")) {
            token = authHeader.substring(7);
        }

        if (SecurityContextHolder.getContext().getAuthentication()!=null) {
            Claims claims = jwtService.verifySignatureAndExtractAllClaims(token);
            if (!jwtService.isTokenExpired(token)){
                UsernamePasswordAuthenticationToken usernamePasswordAuthenticationToken
                        = new UsernamePasswordAuthenticationToken(claims.getSubject(),  null, new ArrayList<>());
                SecurityContextHolder.getContext().setAuthentication(usernamePasswordAuthenticationToken);
            }
        }
            filterChain.doFilter(request, response);

        // Info in rohan branch
    }
}
