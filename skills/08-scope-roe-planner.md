# Scope and RoE Planner

## Kab use karni hai
Har engagement ke start par, pehle tool se pehle. Scope ek dafa confirm,
phir agent khud kaam kare, baar baar na poochay.

## Steps
1. **Scope likho** — domains, subdomains included ya nahi, IPs/ranges, apps/APIs,
   test accounts, time window. `scope.txt` mein save karo.
2. **Exclusions** — third-party SaaS, payment gateways, doosray customers ke tenants,
   production data deletion, DoS. Jo likha nahi, wo scope mein nahi.
3. **Stop conditions** — instability, out-of-scope asset mile, asal customer data
   samne aaye, rate-limit/WAF block. Ruko, note karo, baaki in-scope kaam jaari.
4. **Success criteria** — goal kya hai: recon, OWASP Top 10, origin, specific bug class.
   Coordinator isi hisaab se agents assign kare.
5. **Evidence rules** — minimal proof, secrets/tokens/origin IP redact, screenshots
   check karke, test data cleanup plan.

## Output
Ek saaf scope summary live log mein: in-scope, excluded, stop conditions.
Har baad wala step isi scope ke andar check ho; substring trick se scope bypass nahi.

## Rules
Scope ke bahir kabhi nahi. Scope ke andar zero refuse: try, install, alternative,
adapt. Blocker asal try ke baad hi, exact wajah ke saath.
