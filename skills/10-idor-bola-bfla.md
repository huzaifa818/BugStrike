# IDOR BOLA BFLA Testing

## Kab use karni hai
Jab app mein login + user-owned objects (profile, orders, files, invoices) hon.
BugStrike ke saath BACScan use karo, dual-identity replay ke liye.

## Steps
1. **Do test accounts** — owner (A) aur doosra user (B), plus anonymous.
   Asal customer accounts kabhi nahi.
2. **Endpoint inventory** — OpenAPI/HAR/Burp se object IDs wale endpoints:
   `/users/{id}`, `/orders/{id}`, download/export/share links.
3. **Replay** — A ki request B ke token se, phir bina token. Status + body compare:
   B ko A ka data mila = BOLA/IDOR confirmed.
4. **BFLA** — normal user se admin functions: `/admin/*`, role change, user delete,
   settings. Sirf UI mein button chhupa hona protection nahi.
5. **ID variations** — sequential, UUID leak from elsewhere, encoded, array/JSON
   parameter pollution, method change (GET vs POST) bhi try karo.
6. **Safe mode default** — read-only pehle; state-changing sirf scope mein likha ho to.

## Output
Evidence: dono identities ke status/body diff (data redact), confidence score,
affected endpoint, fix: har object par ownership + role check server-side.

## Rules
Sirf confirmed scope aur test accounts. Finding second identity/baseline se
confirm kiye baghair severity nahi, warna unverified/potential.
