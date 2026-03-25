package org.example.passwordmanager.vault;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface PasswordEntryRepository extends JpaRepository<PasswordEntry, Long> {
    List<PasswordEntry> findAllByUserIdOrderByCreatedAtDesc(Long userId);
}