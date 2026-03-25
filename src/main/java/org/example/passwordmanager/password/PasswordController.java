package org.example.passwordmanager.password;

import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/passwords")
public class PasswordController {

    private final PasswordGeneratorService generator;

    public PasswordController(PasswordGeneratorService generator) {
        this.generator = generator;
    }

    @GetMapping("/generate")
    public String generate(@RequestParam(defaultValue = "20") int length) {
        return generator.generate(length);
    }
}