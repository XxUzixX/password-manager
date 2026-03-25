package org.example.passwordmanager.vault;

import java.time.LocalDateTime;

public record EntryResponse(
        Long id,
        String site,
        String accountEmail,
        String description,
        String password,
        LocalDateTime createdAt
) {}