package org.example.passwordmanager.vault;

import org.example.passwordmanager.password.PasswordGeneratorService;
import org.example.passwordmanager.security.CryptoService;
import org.example.passwordmanager.user.User;
import org.example.passwordmanager.user.UserRepository;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
public class VaultService {

    private final UserRepository userRepository;
    private final PasswordEntryRepository entryRepository;
    private final PasswordGeneratorService generator;
    private final CryptoService crypto;

    public VaultService(UserRepository userRepository,
                        PasswordEntryRepository entryRepository,
                        PasswordGeneratorService generator,
                        CryptoService crypto) {
        this.userRepository = userRepository;
        this.entryRepository = entryRepository;
        this.generator = generator;
        this.crypto = crypto;
    }

    @Transactional
    public EntryResponse createForUser(String userEmail, CreateEntryRequest req) {
        User user = userRepository.findByEmail(userEmail)
                .orElseThrow(() -> new BadCredentialsException("Bad credentials"));

        String site = normalize(req.site());
        String accountEmail = normalize(req.accountEmail());
        String description = normalize(req.description());

        String plaintext;
        if (req.password() != null && !req.password().isBlank()) {
            plaintext = req.password();
        } else {
            int len = (req.length() == null) ? 20 : req.length();
            plaintext = generator.generate(len);
        }

        var enc = crypto.encrypt(plaintext);

        PasswordEntry e = new PasswordEntry();
        e.setUser(user);
        e.setSite(site);
        e.setAccountEmail(accountEmail);
        e.setDescription(description);
        e.setPasswordCiphertext(enc.ciphertextB64());
        e.setPasswordNonce(enc.nonceB64());

        PasswordEntry saved = entryRepository.save(e);

        return new EntryResponse(saved.getId(), saved.getSite(), saved.getAccountEmail(),
                saved.getDescription(), plaintext, saved.getCreatedAt());
    }

    @Transactional(readOnly = true)
    public List<EntryResponse> listForUser(String userEmail) {
        User user = userRepository.findByEmail(userEmail)
                .orElseThrow(() -> new BadCredentialsException("Bad credentials"));

        return entryRepository.findAllByUserIdOrderByCreatedAtDesc(user.getId()).stream()
                .map(e -> new EntryResponse(
                        e.getId(),
                        e.getSite(),
                        e.getAccountEmail(),
                        e.getDescription(),
                        crypto.decrypt(e.getPasswordCiphertext(), e.getPasswordNonce()),
                        e.getCreatedAt()
                ))
                .toList();
    }

    private String normalize(String s) {
        if (s == null) return null;
        String t = s.trim();
        return t.isEmpty() ? null : t;
    }
}