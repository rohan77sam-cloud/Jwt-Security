package com.tyss.ibm.spring_security;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Autowired
    private JwtFilter jwtFilter;

    @Bean
    public SecurityFilterChain basicAuth(HttpSecurity http) {
                http.csrf(csrf -> csrf.disable())
                    .authorizeHttpRequests(auth ->
                                            auth
                                                .requestMatchers("/user/**")
                                                .permitAll()
                                                .anyRequest().authenticated())
                    .addFilterBefore(jwtFilter, UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }


    // Creating a bean for the UserService
    @Bean
    public UserDetailsService userDetailsService() {
        return new UserService();
    }


    // Filters are the classes where the request actually lands and authentication starts from here.  FOr form based authentication we have UsernamePasswordAuthenticationFilter; and for basic authentication we have BasicAuthenticationFIlter.
    // The core logic of authentication takes place inside the AuthenticationProvider. For both form based and basic authentication the provider is -> DaoAuthenticationProvider. Password matching and fetching and retrieval of the user occurs in the DaoAuthenticationProvider.
    // So we need to configure the DaoAuthenticationProvider
    @Bean
    public AuthenticationManager authenticationManagerBean(UserDetailsService userDetailsService, PasswordEncoder passwordEncoder) throws Exception {
        DaoAuthenticationProvider daoAuthenticationProvider = new DaoAuthenticationProvider(userDetailsService);
        daoAuthenticationProvider.setPasswordEncoder(passwordEncoder);
        return new ProviderManager(daoAuthenticationProvider);
    }

    // SpringSEcurity doesn't want us to store the password simply like "12345"
    // They want us to encode the password by enabling PasswordEncoder and save it to database
    // SpringSecurity will automatically decode these encoded passwords.
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }



}

