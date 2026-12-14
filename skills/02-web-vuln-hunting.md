# Web Vuln Hunting Savage

## Kab use karni hai
Deep Recon ke baad, jab live web apps + technology maloom ho. Technology ke
hisaab se tool chuno, blind sab kuch sab par nahi. Files `$WORK` mein rakho.

## Steps
1. **Parameter discovery** — gau/wayback/katana URLs se `?` wali alag karo, phir `arjun -u https://$TARGET/ -oJ $WORK/arjun.json`, paramspider.
   Kyun: SQLi/XSS/SSRF param se ghusta hai. 0 param milein to JS endpoints + arjun bruteforce, rukna nahi.
2. **Nuclei broad** — `nuclei -list $WORK/live.txt -severity critical,high,medium -rl 50 -o $WORK/nuclei.txt`, phir technology tags (wordpress, laravel, graphql, api waghera).
   Kyun: known CVE/misconfig jaldi pakarta hai. Finding ko curl se manually confirm karo, sirf template par report nahi.
3. **SQLi** — `sqlmap -m $WORK/param_urls.txt --batch --random-agent --level 3 --risk 2 --output-dir=$WORK/sqlmap`.
   Kyun: SQLi = database control. Confirm ho to severity critical, phir `--dump-all` aur `--os-shell` tak jao, evidence (DBMS, param, payload) note karo. Alternative: manual quote/boolean/time test, nuclei sqli tags.
4. **XSS** — `katana -u https://$TARGET -d 3 -silent | dalfox pipe --silence -o $WORK/dalfox.txt`.
   Kyun: reflected/stored/DOM XSS session hijack karta hai. Custom payload file chahiye to pehle khud banao, ghair-mojood file ka naam mat likho. Blind XSS ke liye interactsh-client OOB. Alternative: XSStrike (GitHub se), gf xss + manual.
5. **Open redirect** — gf redirect URLs par curl se `//evil.example` aur `/\evil.example` test, Location header evidence.
   Kyun: phishing/OAuth token chori. Koi `openredirect.py` script mojood nahi, asal tareeqa yahi hai. Alternative: nuclei redirect tags.
6. **LFI/RFI** — `ffuf -w /usr/share/seclists/Fuzzing/LFI/LFI-Jhaddix.txt -u "https://$TARGET/page?file=FUZZ" -mc 200 -ac`.
   Kyun: LFI se config/credentials. `/etc/passwd` mile to config files tak jao. RFI mile to shell upload tak jao.
7. **SSRF** — URL-fetch params par interactsh OOB URL bhejo, callback evidence lo.
   Kyun: internal network/cloud metadata. OOB confirm ho to `169.254.169.254` cloud metadata tak jao. Alternative: nuclei ssrf, Burp Collaborator (agar available).
8. **SSTI** — param mein `{{7*7}}`/`${7*7}` bhej kar 49 confirm karo, phir engine pehchano.
   Kyun: SSTI aksar RCE banta hai. 49 confirm ho to engine ke hisaab se RCE payload tak jao. Alternative: tplmap (GitHub clone, PyPI naam andazay se nahi).
9. **IDOR/BOLA** — BugStrike ke saath wala BACScan use karo (dual-identity replay, safe mode default), apne do test accounts se. Koi `idor_finder.py` mojood nahi.
   Kyun: doosray user ka data = critical. Asal customer accounts kabhi nahi, sirf test accounts.
10. **File upload** — pehle harmless test file (txt/png) se extension/MIME/content-type check karo.
    Kyun: upload bypass RCE ban sakta hai. Bypass mile to webshell/reverse shell tak jao, extension bypass (.php5, .phtml, .phar, double extension) sab try karo.
11. **CSRF/CORS/headers** — apne test account par state-changing request baghair token, Origin reflection + `Access-Control-Allow-Credentials` check, security headers curl `-sI` se.
    Kyun: `ACAO: *` akela critical nahi; credentials ke saath origin reflect ho to high. CSRF mein asal user ka email/data kabhi mat badlo, sirf apna test account.

## Tool choices
- Primary: nuclei, sqlmap, dalfox, katana, gau, arjun, ffuf, feroxbuster, commix, BACScan, interactsh-client, curl.
- Fail alternatives: sqlmap→manual boolean/time; dalfox→XSStrike; ffuf→feroxbuster/gobuster/dirsearch; nuclei→nikto/wapiti; arjun→paramspider/x8.
- Tool missing ho to auto-install user-level pehle (go/pipx/gem/npm/GitHub release), apt sudo passwordless ho to. Fail ho to exact manual command + alternative, baaki hunting jaari. Package naam andazay se kabhi nahi, sirf asal upstream.

## Output
- Evidence: nuclei.txt, sqlmap output, dalfox.txt, ffuf results, BACScan report, curl request/response jora har finding ke saath. Secrets/cookies redact.
- Severity: SQLi/RCE/SSRF-to-internal/LFI-config/upload-RCE = critical; stored XSS/IDOR/CSRF-account = high; reflected XSS/open redirect = medium (context se badal sakta hai).
- Report JSON: `{"skill":"web_vuln_hunting","vulns":[{"type":"sqli","url":"...","param":"id","severity":"critical","evidence":"...","confirmed":true}]}`

## Rules
- Sirf confirmed scope + subdomains, test accounts sirf apne.
- Zero refuse in scope: try, install, alternative, parameter badlo, adapt. "Nahi kar sakta" kabhi nahi.
- Confirmed scope ke andar har step poora karo, aadha proof par mat ruko. Scope ke bahir system block karega, wahi ek hadd hai.
- Blocker asal try ke baad: exact wajah + manual command + baaki jaari.
- Root na mile to user-level tareeqa; sudo password kabhi mat mango/store karo.
- Rate limit/WAF aaye to rate kam, random-agent, delay; rukna nahi. DoS default nahi.
- Har step ki wajah live log mein, asal tool/flags, ghair-mojood script ke naam kabhi nahi.
