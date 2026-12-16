# DMARC SPF DKIM Audit

## Kab use karni hai
Server agent ke DNS check mein: domain ki email spoofing protection audit
aur exact fix records. Passive DNS only, mail bhejna default nahi.

## Steps
1. **Records nikalo** — `dig TXT $TARGET` (SPF), `dig TXT _dmarc.$TARGET`,
   DKIM selectors (google, selector1/2, default) `dig TXT <sel>._domainkey.$TARGET`,
   MX records bhi.
2. **SPF check** — `-all` hai ya `~all`/`+all`, 10 DNS lookup limit, duplicate
   SPF record, purane includes jo ab use nahi hote.
3. **DMARC check** — policy `none`/`quarantine`/`reject`, pct, rua reporting,
   alignment (aspf/adkim), subdomain policy sp.
4. **DKIM check** — key size (1024 kamzor, 2048 behtar), selector mojood hai,
   test mode `t=y` to nahi.
5. **Fix records likho** — exact tayyar TXT values do, policy ko step-by-step
   none se quarantine se reject tak le jane ka plan, ek dum reject nahi.

## Output
Har record ki halat, spoofing risk, exact fix record, severity:
DMARC none/missing = medium, SPF +all = high. Evidence dig output.

## Rules
Sirf confirmed scope domain. Asal spoofed mail bhejna sirf scope mein
saaf likha ho to, warna sirf record audit.
