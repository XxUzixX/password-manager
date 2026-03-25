package org.example.passwordmanager.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

@Configuration
public class SecurityBeans {

    @Bean
    public PasswordEncoder passwordEncoder() {
        int saltLength = 16;   // bytes (OK)
        int hashLength = 32;   // bytes (OK)
        int parallelism = 1;
        int memoryKiB = 19 * 1024; // 19 MiB = 19456 KiB
        int iterations = 2;

        return new Argon2PasswordEncoder(saltLength, hashLength, parallelism, memoryKiB, iterations);
    }
}