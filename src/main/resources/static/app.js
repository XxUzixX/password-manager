document.addEventListener("DOMContentLoaded", () => {


    function show(el, text, kind) {
        if (!el) return;
        el.style.display = "block";
        el.classList.remove("ok", "bad", "warn");
        if (kind) el.classList.add(kind);
        el.textContent = text || "";
    }

    async function postJson(url, data) {
        return fetch(url, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(data),
            credentials: "include"
        });
    }

    async function getJson(url) {
        const res = await fetch(url, { credentials: "include" });
        const txt = await res.text();
        if (!res.ok) throw new Error(txt || `HTTP ${res.status}`);
        return txt ? JSON.parse(txt) : null;
    }

    function escapeHtml(s) {
        return String(s ?? "").replace(/[&<>"']/g, c => ({
            '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
        }[c]));
    }

    // ---------- password strength (live) ----------
    function estimateEntropyBits(pw) {
        if (!pw) return 0;

        let pool = 0;
        if (/[a-z]/.test(pw)) pool += 26;
        if (/[A-Z]/.test(pw)) pool += 26;
        if (/[0-9]/.test(pw)) pool += 10;
        if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;

        if (pool === 0) return 0;

        const L = pw.length;
        let bits = L * Math.log2(pool);

        const unique = new Set(pw).size;
        const repeatFactor = unique / L;
        bits *= (0.7 + 0.3 * repeatFactor);

        return Math.max(0, Math.round(bits));
    }

    function strengthLabel(bits, length) {
        if (length === 0) return { label: "—", kind: "", pct: 0 };
        if (length < 12) return { label: "Za krótkie", kind: "bad", pct: 15 };
        if (bits < 45) return { label: "Słabe", kind: "bad", pct: 30 };
        if (bits < 65) return { label: "Średnie", kind: "warn", pct: 60 };
        if (bits < 85) return { label: "Dobre", kind: "ok", pct: 80 };
        return { label: "Bardzo dobre", kind: "ok", pct: 100 };
    }

    function updateStrengthUI(pw) {
        const strengthText = document.getElementById("strengthText");
        const entropyText = document.getElementById("entropyText");
        const strengthBar = document.getElementById("strengthBar");
        const strengthBox = document.getElementById("strengthBox");


        if (!strengthText || !entropyText || !strengthBar || !strengthBox) return;

        const bits = estimateEntropyBits(pw);
        const s = strengthLabel(bits, pw.length);

        strengthBox.classList.remove("ok", "bad", "warn");
        if (s.kind) strengthBox.classList.add(s.kind);

        strengthText.textContent = s.label;
        entropyText.textContent = pw ? `Entropia ~ ${bits} bitów` : "";
        strengthBar.style.width = `${s.pct}%`;
    }

    function updateMatchUI(pw1, pw2) {
        const hint = document.getElementById("matchHint");
        if (!hint) return true;

        if (!pw1 && !pw2) { hint.textContent = ""; return true; }
        if (!pw2) { hint.textContent = ""; return true; }

        const ok = pw1 === pw2;
        hint.textContent = ok ? "Hasła pasują." : "Hasła NIE pasują.";
        hint.style.color = ok ? "var(--ok)" : "var(--bad)";
        return ok;
    }

    // ---------- REGISTER ----------
    const registerForm = document.getElementById("registerForm");
    if (registerForm) {
        const msg = document.getElementById("regMsg");
        const btn = document.getElementById("registerBtn");
        const emailEl = document.getElementById("regEmail");
        const pw1El = document.getElementById("regPassword");
        const pw2El = document.getElementById("regPassword2");

        const liveUpdate = () => {
            const pw1 = pw1El?.value || "";
            const pw2 = pw2El?.value || "";
            updateStrengthUI(pw1);
            const matchOk = updateMatchUI(pw1, pw2);
            if (btn) btn.disabled = !(matchOk && pw1.length >= 12);
        };

        pw1El?.addEventListener("input", liveUpdate);
        pw2El?.addEventListener("input", liveUpdate);
        liveUpdate();

        registerForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            if (msg) msg.style.display = "none";

            const email = emailEl?.value || "";
            const pw1 = pw1El?.value || "";
            const pw2 = pw2El?.value || "";

            if (pw1.length < 12) {
                show(msg, "Hasło jest za krótkie (min. 12).", "bad");
                return;
            }
            if (pw1 !== pw2) {
                show(msg, "Hasła nie są takie same.", "bad");
                return;
            }

            const res = await postJson("/auth/register", { email, password: pw1 });
            if (res.ok) {
                show(msg, "Rejestracja OK. Teraz zaloguj się.", "ok");
                registerForm.reset();
                liveUpdate();
            } else {
                const txt = await res.text().catch(() => "");
                show(msg, "Błąd rejestracji: " + (txt || "sprawdź dane"), "bad");
            }
        });
    }

    // ---------- LOGIN ----------
    const loginForm = document.getElementById("loginForm");
    if (loginForm) {
        loginForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            const msg = document.getElementById("loginMsg");

            const email = document.getElementById("loginEmail")?.value || "";
            const password = document.getElementById("loginPassword")?.value || "";

            const res = await postJson("/auth/login", { email, password });
            if (res.ok) {
                show(msg, "Zalogowano. Przekierowanie do vault...", "ok");
                window.location.href = "/vault.html";
            } else {
                show(msg, "Błędne dane lub konto zablokowane.", "bad");
            }
        });
    }

    // ---------- LOGOUT (button id="logoutBtn") ----------
    const logoutBtn = document.getElementById("logoutBtn");
    if (logoutBtn) {
        logoutBtn.addEventListener("click", async () => {
            await fetch("/auth/logout", { method: "POST", credentials: "include" });
            window.location.href = "/login.html";
        });
    }

    // ---------- VAULT: list + create ----------
    async function loadEntries() {
        const msg = document.getElementById("listMsg");
        const body = document.getElementById("entriesBody");
        if (!body) return;

        body.innerHTML = "";

        try {
            const entries = await getJson("/api/vault/entries");

            if (!entries || entries.length === 0) {
                if (msg) show(msg, "Brak wpisów. Dodaj pierwszy.", "warn");
                return;
            }
            if (msg) msg.style.display = "none";

            for (const e of entries) {
                const tr = document.createElement("tr");

                const site = e.site ?? "";
                const accEmail = e.accountEmail ?? "";
                const desc = e.description ?? "";
                const pass = e.password ?? "";
                const created = e.createdAt ? e.createdAt.replace("T", " ").slice(0, 19) : "";

                tr.innerHTML = `
          <td>${escapeHtml(site)}</td>
          <td>${escapeHtml(accEmail)}</td>
          <td>${escapeHtml(desc)}</td>
          <td class="mono">${escapeHtml(pass)}</td>
          <td class="small">${escapeHtml(created)}</td>
          <td><button class="btn" data-copy="${escapeHtml(pass)}" type="button">Kopiuj</button></td>
        `;
                body.appendChild(tr);
            }

            body.querySelectorAll("button[data-copy]").forEach(btn => {
                btn.addEventListener("click", async () => {
                    const val = btn.getAttribute("data-copy") || "";
                    if (!val) return;
                    await navigator.clipboard.writeText(val);
                    if (msg) {
                        show(msg, "Skopiowano hasło do schowka.", "ok");
                        setTimeout(() => { msg.style.display = "none"; }, 1200);
                    }
                });
            });

        } catch (err) {
            if (msg) show(msg, "Nie mogę pobrać listy (najczęściej brak logowania).", "bad");
        }
    }

    const refreshBtn = document.getElementById("refreshBtn");
    if (refreshBtn) refreshBtn.addEventListener("click", loadEntries);

    const entryForm = document.getElementById("entryForm");
    if (entryForm) {
        entryForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            const msg = document.getElementById("entryMsg");

            const site = document.getElementById("site")?.value || null;
            const accountEmail = document.getElementById("accountEmail")?.value || null;
            const description = document.getElementById("description")?.value || null;

            const manualPassword = document.getElementById("manualPassword")?.value || null;
            const length = Number(document.getElementById("genLength")?.value || 20);

            const payload = {
                site,
                accountEmail,
                description,
                password: manualPassword,
                length: manualPassword ? null : length
            };

            const res = await postJson("/api/vault/entries", payload);
            if (res.ok) {
                const created = await res.json().catch(() => null);
                if (msg) show(msg, "Zapisano. Hasło: " + (created?.password ?? "(ukryte)"), "ok");

                // czyść to co zwykle zmieniasz
                const descEl = document.getElementById("description");
                const mpEl = document.getElementById("manualPassword");
                if (descEl) descEl.value = "";
                if (mpEl) mpEl.value = "";

                await loadEntries();
            } else {
                const txt = await res.text().catch(() => "");
                if (msg) show(msg, "Błąd zapisu: " + (txt || "brak logowania?"), "bad");
            }
        });


        loadEntries();
    }

});