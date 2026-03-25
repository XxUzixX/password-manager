package org.example.passwordmanager.auth;

import org.springframework.stereotype.Component;

import java.util.Set;

@Component
public class PasswordPolicyService {

    private static final Set<String> VERY_COMMON = Set.of(
            "password", "password123", "12345678", "123456789", "qwerty123",
            "admin12345", "letmein123", "iloveyou123"
    );

    public void validateForRegistration(String email, String password) {
        if (password == null) throw new IllegalArgumentException("Password required");


        int len = password.codePointCount(0, password.length());
        if (len < 12) throw new IllegalArgumentException("Password too short (min 12)");
        if (len > 128) throw new IllegalArgumentException("Password too long (max 128)");

        // ASVS: dozwolone spacje, brak obcinania
        if (password.trim().isEmpty()) throw new IllegalArgumentException("Password cannot be blank/spaces only");

        if (email != null && password.equalsIgnoreCase(email.trim())) {
            throw new IllegalArgumentException("Password cannot equal email");
        }

        String lower = password.toLowerCase();
        if (VERY_COMMON.contains(lower)) {
            throw new IllegalArgumentException("Password is too common");
        }
    }
}