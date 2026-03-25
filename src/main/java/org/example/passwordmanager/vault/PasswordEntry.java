package org.example.passwordmanager.vault;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.example.passwordmanager.user.User;

import java.time.LocalDateTime;

@Getter
@Setter
@Entity
@NoArgsConstructor
@Table(name = "password_entries")
public class PasswordEntry {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;


    @ManyToOne(optional = false, fetch = FetchType.LAZY)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;


    @Column(length = 255)
    private String site;


    @Column(name = "account_email", length = 255)
    private String accountEmail;


    @Column(length = 500)
    private String description;


    @Column(name = "password_ciphertext", nullable = false, length = 2000)
    private String passwordCiphertext;


    @Column(name = "password_nonce", nullable = false, length = 200)
    private String passwordNonce;

    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt = LocalDateTime.now();
}