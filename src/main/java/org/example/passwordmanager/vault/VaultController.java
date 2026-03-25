package org.example.passwordmanager.vault;

import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/vault")
public class VaultController {

    private final VaultService vaultService;

    public VaultController(VaultService vaultService) {
        this.vaultService = vaultService;
    }

    @PostMapping("/entries")
    public ResponseEntity<EntryResponse> create(@RequestBody @Valid CreateEntryRequest req,
                                                Authentication authentication) {
        String email = authentication.getName(); // bo w UserDetails ustawiliśmy email jako username
        return ResponseEntity.ok(vaultService.createForUser(email, req));
    }

    @GetMapping("/entries")
    public ResponseEntity<List<EntryResponse>> list(Authentication authentication) {
        String email = authentication.getName();
        return ResponseEntity.ok(vaultService.listForUser(email));
    }
}