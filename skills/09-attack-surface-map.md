# Attack Surface Map

## Kab use karni hai
Deep Recon (Skill 1) ke data ko ek map mein badalne ke liye: kya hai, kahan hai,
kis agent ko jayega. Passive pehle, active baad mein.

## Steps
1. **Inventory** — live hosts, IPs, ports/services, tech stack, CDN/WAF, login/admin
   panels, APIs, upload points, JS endpoints ek table mein.
2. **Trust boundaries** — public, authenticated user, admin, internal-only.
   Har asset ko boundary do; boundary cross karne wala bug zyada severe.
3. **High-value targets** — auth, password reset, payment, file upload, admin,
   API keys wale endpoints, purane/staging subdomains pehle.
4. **Agent assignment** — web agent ko web apps, api agent ko APIs, wordpress agent
   ko WP, server agent ko ports/TLS/DNS, takeover agent ko dangling DNS.
5. **Coverage track** — kya test hua, kya baaki hai, per-domain memory mein save
   taake ruka kaam wahin se resume ho.

## Output
Attack surface table + agent assignments + coverage gaps. Sirf list info hai;
exposed admin/.git/.env high/critical ki taraf jata hai confirm ke baad.

## Rules
Sirf confirmed scope + subdomains. Technology pehle, blind bruteforce baad mein.
Zero refuse in scope, alternative tool hamesha ready.
