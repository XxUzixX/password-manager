package org.example.passwordmanager.auth;

import jakarta.transaction.Transactional;
import org.example.passwordmanager.user.User;
import org.example.passwordmanager.user.UserRepository;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.LocalDateTime;

@Service
public class AuthService {

    private static final int MAX_FAILED_ATTEMPTS = 5;
    private static final Duration LOCK_DURATION = Duration.ofMinutes(15);

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    private final PasswordPolicyService passwordPolicy;

    public AuthService(UserRepository userRepository,
                       PasswordEncoder passwordEncoder,
                       PasswordPolicyService passwordPolicy) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.passwordPolicy = passwordPolicy;
    }


    @Transactional
    public void register(RegisterRequest req) {
        String email = normalizeEmail(req.email());

        if (userRepository.existsByEmail(email)) {
            throw new IllegalArgumentException("Email already exists");
        }

        passwordPolicy.validateForRegistration(email, req.password());

        User user = new User(email, passwordEncoder.encode(req.password()));
        userRepository.save(user);
    }

    @Transactional
    public void login(LoginRequest req) {
        String email = normalizeEmail(req.email());

        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new BadCredentialsException("Bad credentials"));

        LocalDateTime now = LocalDateTime.now();

        if (user.getLockUntil() != null && user.getLockUntil().isAfter(now)) {
            throw new BadCredentialsException("Bad credentials");
        }

        boolean ok = passwordEncoder.matches(req.password(), user.getPasswordHash());

        if (!ok) {
            int failed = user.getFailedLoginCount() + 1;
            user.setFailedLoginCount(failed);

            if (failed >= MAX_FAILED_ATTEMPTS) {
                user.setLockUntil(now.plus(LOCK_DURATION));
                user.setFailedLoginCount(0);
            }

            userRepository.save(user);
            throw new BadCredentialsException("Bad credentials");
        }

        user.setFailedLoginCount(0);
        user.setLockUntil(null);
        userRepository.save(user);

    }

    private String normalizeEmail(String email) {
        return email == null ? null : email.trim().toLowerCase();
    }
}