package org.example.passwordmanager.password;

import org.springframework.stereotype.Service;

import java.security.SecureRandom;

@Service
public class PasswordGeneratorService {
    private static final SecureRandom RNG = new SecureRandom();
    private static final String LOWER = "abcdefghijklmnopqrstuvwxyz";
    private static final String UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static final String DIGIT = "0123456789";
    private static final String SYMBOL = "!@#$%^&*()-_=+[]{};:,.?";
    private static final String ALL = LOWER + UPPER + DIGIT + SYMBOL;

    public String generate(int length) {
        if (length < 12 || length > 128) throw new IllegalArgumentException("length 12..128");
        char[] pass = new char[length];
        pass[0] = LOWER.charAt(RNG.nextInt(LOWER.length()));
        pass[1] = UPPER.charAt(RNG.nextInt(UPPER.length()));
        pass[2] = DIGIT.charAt(RNG.nextInt(DIGIT.length()));
        pass[3] = SYMBOL.charAt(RNG.nextInt(SYMBOL.length()));
        for (int i = 4; i < length; i++) pass[i] = ALL.charAt(RNG.nextInt(ALL.length()));
        for (int i = pass.length - 1; i > 0; i--) {
            int j = RNG.nextInt(i + 1);
            char t = pass[i]; pass[i] = pass[j]; pass[j] = t;
        }
        return new String(pass);
    }
}