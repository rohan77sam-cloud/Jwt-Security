package com.tyss.ibm.spring_security;

import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

@Service
public class UserService implements UserDetailsService {

    @Autowired
    public UserRepository userRepository;

    public UserEntity getUserFromUsername(String username) {
        return userRepository.findByUsernameAndIsActive(username, true)
                .orElseThrow(() -> new UsernameNotFoundException("Username not found"));


    }

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        // We need to passs all the user information(from the getUserFromUsername method) into this UserDetails
        // This is how we will be integrating our database with the SpringSecurity

        UserEntity user = getUserFromUsername(username);
        return User.builder()
                    .username(user.getUsername())
                    .password(user.getPassword())
                    .build();
    }
}
