package org.example.passwordmanager.vault;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;

public record CreateEntryRequest(
        String site,
        String accountEmail,
        String description,
        String password,
        @Min(12) @Max(128) Integer length
) {}