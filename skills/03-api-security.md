# API Security Savage

## Kab use karni hai
Recon mein `/api/`, `/graphql`, `/v1/`, `/rest/`, swagger mile, ya stack mein
API framework (Express, Django REST, Spring, Laravel API) detect ho. Tokens
sirf env var se (`$API_TOKEN`), report/log mein kabhi print nahi. Files `$WORK` mein.

## Steps
1. **Endpoint discovery** — `katana -u https://$TARGET -d 2 -jc -silent | grep -iE "api|graphql|v1|rest|swagger" > $WORK/api_endpoints.txt`, saath JS files se routes.
   Kyun: chhupe endpoints hi asal surface hain. 0 milein to wordlist fuzzing (step 2), rukna nahi.
2. **Swagger/OpenAPI + route bruteforce** — `ffuf -w /usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt -u https://$TARGET/FUZZ -mc 200,401,403 -ac`, aur `kr scan https://$TARGET -w /usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt` (kiterunner).
   Kyun: swagger.json mile to poora API map mil jata hai. 401/403 bhi note karo, endpoint mojood hai.
3. **Auth check** — baghair token, khaali token, ghalat token se protected endpoint: `curl -s -o /dev/null -w "%{http_code}" https://$TARGET/api/admin/users`.
   Kyun: 200 baghair auth = critical. Method badlo (GET/POST/PUT), trailing slash, case, `X-Original-URL` header bhi try karo.
4. **BOLA/IDOR + mass assignment** — BACScan dual-identity (do test accounts), phir apne account par PATCH mein `role`/`is_admin` jaisay extra fields bhej kar dekho server leta hai ya nahi.
   Kyun: doosray user ka data ya privilege badhna critical hai. Asal users ka data kabhi nahi, sirf test accounts, role badal jaye to privilege escalation confirm hai, evidence note karo.
5. **Rate limit check** — login/OTP endpoint par chhoti tadaad (10-20) ghalat koshishein apne test account par, 429/lockout aata hai ya nahi.
   Kyun: rate limit na ho to brute force mumkin hai, ye finding hai. Rate limit na ho to password spray/bruteforce aage barhao, lockout aaye to rate kam karke jaari rakho.
6. **GraphQL introspection** — `curl -s https://$TARGET/graphql -H "Content-Type: application/json" -d '{"query":"{__schema{types{name}}}"}'`.
   Kyun: schema leak = poora map. Introspection band ho to clairvoyance se field suggestion bruteforce, graphql-cop audit (GitHub clone se: `git clone https://github.com/dolevf/graphql-cop`, PyPI se `pip install graphql-cop` kabhi nahi, wo naam asal tool ka nahi).
7. **GraphQL abuse checks** — batching, alias overload, depth, field suggestion, sensitive fields (email/role) apne test account se.
   Kyun: batching se rate limit bypass hota hai. Depth/batching se data extraction tak jao.
8. **NoSQL injection** — login/search par `{"username":{"$gt":""},"password":{"$gt":""}}` jaisay operator payloads apne test account ke context mein.
   Kyun: Mongo operator auth bypass kar sakta hai. Alternative: nosqlmap (GitHub clone). Bypass mil jaye to andar ja kar evidence lo.
9. **JWT** — `jwt_tool "$API_TOKEN"` se decode, alg none, kamzor secret (john/hashcat chhoti wordlist), expired token, kid/jku header checks.
   Kyun: JWT tootay to poora auth toot-ta hai. Secret crack/alg none mile to token bana kar admin access confirm karo. Token report mein redact.
10. **Hidden params + fuzzing** — `arjun -u https://$TARGET/api/search -m GET`, `ffuf -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt -u "https://$TARGET/api/search?FUZZ=test" -mc 200,500 -ac -H "Authorization: Bearer $API_TOKEN"`.
    Kyun: chhupe param backend process karta hai. 500 aaye to param interesting hai, manually confirm karo.
11. **CORS/verb tampering** — Origin reflection + credentials, GET ki jagah HEAD/OPTIONS/PUT, content-type badal kar (json/form/xml) auth bypass try.
    Kyun: API aksar ek method par sakht, doosray par dheeli hoti hai.

## Tool choices
- Primary: katana, ffuf, kiterunner (kr), arjun, BACScan, clairvoyance, graphql-cop (GitHub), jwt_tool, nuclei (api/graphql tags), curl, jq.
- Fail alternatives: ffuf→feroxbuster/gobuster; katana→hakrawler/gospider; arjun→paramspider/x8; jwt_tool→manual base64 decode + john; graphql-cop→manual curl queries.
- Tool missing ho to auto-install user-level pehle (go/pipx/GitHub clone/release), apt sudo passwordless ho to. Fail ho to exact manual command + alternative, baaki jaari. PyPI/npm naam andazay se kabhi nahi (graphql-cop is ki misaal hai).

## Output
- Evidence: api_endpoints.txt, swagger file, har finding ka curl request/response jora (token redact), BACScan report, graphql schema summary.
- Severity: auth bypass/BOLA data/privilege escalation/JWT forgery = critical; introspection+ sensitive fields, mass assignment = high; rate limit missing, verbose errors = medium.
- Report JSON: `{"skill":"api_security","target":"...","endpoints":0,"vulns":[{"type":"bola","url":"...","severity":"critical","evidence":"...","confirmed":true}]}`

## Rules
- Sirf confirmed scope, sirf apne test accounts/tokens. Token/secret kabhi print/store nahi, sirf env se.
- Zero refuse in scope: try, install, alternative, technique badlo. "Nahi kar sakta" kabhi nahi.
- Confirmed scope ke andar har step poora karo, aadha proof par mat ruko. Scope ke bahir system block karega, wahi ek hadd hai.
- Blocker asal try ke baad: exact wajah + manual command + baaki jaari.
- Root na mile to user-level tareeqa; sudo password kabhi mat mango/store karo.
- Rate limit aaye to rate kam karo, ye khud ek achi finding note hai. Har step ki wajah live log mein, asal flags.
