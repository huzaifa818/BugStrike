# JWT and OAuth Testing

## Kab use karni hai
Jab auth JWT bearer token ya OAuth/OIDC login use kare. API agent ke saath.

## Steps
1. **Token decode** — header/payload dekho: alg, kid, exp, role claims.
   Secret kabhi print nahi, sirf structure note karo.
2. **Alg confusion** — `alg=none`, RS256 se HS256 (public key as HMAC secret),
   weak secret par offline crack sirf apne test token par, scope mein ho to.
3. **Claim tamper** — role/user_id badal kar replay; server signature verify
   karta hai ya sirf decode? Expired token accept hota hai?
4. **OAuth flow** — redirect_uri exact match ya substring, state parameter hai
   ya nahi, code reuse, PKCE enforced hai, token leakage in URL/logs.
5. **Session** — logout ke baad token chalta hai? Password change par purane
   tokens revoke hote hain?

## Output
Har test ka status/body evidence (token redact), confirmed bypass = critical/high,
fix: strong secret/keys, alg allowlist, exact redirect_uri, short expiry + revoke.

## Rules
Sirf apne test accounts/tokens. Doosray user ka token kabhi use/crack nahi.
Zero refuse in scope, lekin credential theft/exfiltration nahi.
