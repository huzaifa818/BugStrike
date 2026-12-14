# Deep Recon Savage

## Kab use karni hai
Har engagement ka pehla step, scope confirm hote hi. Target ka poora surface:
subdomains, live hosts, IPs, technology, CDN/WAF, origin candidates, ports,
URLs, parameters, JS, exposed files, ASN. Technology pehle, blind bruteforce
baad mein. Kaam ki files `$WORK` mein rakho (masalan `reports/work-<target>/`,
pehle `mkdir -p $WORK`), `/tmp` par bharosa nahi.

## Steps
1. **Passive subdomains parallel** — `subfinder -d $TARGET -all -recursive -silent -o $WORK/subs_passive.txt` saath amass passive, assetfinder, findomain, chaos.
   Kyun: har source alag data deta hai. Result: 0 aayein to doosra source/tool, 50+ aayein to agla step. Ek source fail ho to baaki jaari.
2. **Active DNS bruteforce** — pehle resolvers: `curl -sL https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt -o $WORK/resolvers.txt`, phir `puredns bruteforce /usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt $TARGET -r $WORK/resolvers.txt -w $WORK/subs_active.txt`.
   Kyun: passive miss kar deta hai. Wildcard check lazmi, puredns wildcard filter karta hai. Alternative: shuffledns (wahi resolvers file), massdns, alterx permutations + dnsx.
3. **Resolve + live probe** — `dnsx -l $WORK/subs_all.txt -a -resp -silent -o $WORK/resolved.txt`, phir `httpx -l $WORK/subs_all.txt -silent -sc -title -td -fr -timeout 10 -retries 1 -o $WORK/live.txt`.
   Kyun: sirf live host kaam ka hai; status/title/tech ek saath. 200/301/302/401/403 sab note karo, 403 bhi surface hai. Alternative: httprobe, curl headers.
4. **Technology fingerprint** — `whatweb -i $WORK/live_hosts.txt --open-timeout=10 --read-timeout=15 --log-json=$WORK/whatweb.json` + curl `-sI` headers + wafw00f.
   Kyun: agla tool technology decide karti hai. WordPress mile to Skill 4, API mile to Skill 3, React/Next mile to JS crawl. Live log mein "Technology mili: ..." lazmi batao. Alternative: webanalyze, httpx -td.
   Connect fail ho (curl/httpx/whatweb timeout) to wahi host repeat mat karo: passive recon + subdomains probe par pivot karo.
5. **CDN/WAF + origin candidates** — `cdncheck -i $WORK/ips.txt -resp`, wafw00f, phir origin ke liye BugStrike ka apna `flare_origin` action (FlareTracePro logic), crt.sh, uncover/shodan (API key env se, kabhi print nahi).
   Kyun: CDN ke peeche asal server chhupa hota hai. Origin candidate mile to Skill 5. Alternative: dig A/AAAA + whois IP, Cloudflare IP ranges se compare.
6. **Ports** — pehle `naabu -list $WORK/ips.txt -top-ports 1000 -silent`, phir confirm `nmap -sV -T4 --top-ports 1000 -n -Pn -iL $WORK/ips.txt -oN $WORK/nmap.txt -oX $WORK/nmap.xml`.
   Kyun: web ke ilawa SSH/DB/RDP/Redis surface badhata hai. Root ho to `-sS`, root na ho to `nmap --unprivileged -sT` fallback, rukna nahi. Note: `-p-` saaray 65535 ports hain, top-1000 nahi; waqt ho to full `-p-` scan bhi karo. Alternative: rustscan, masscan (root mange to fallback).
7. **URL discovery** — `gau --subs --threads 10 $TARGET > $WORK/gau.txt`, `waybackurls $TARGET > $WORK/wayback.txt`, `katana -list $WORK/live.txt -d 3 -jc -kf all -silent -o $WORK/katana.txt` parallel.
   Kyun: purane endpoints, params, backup files goldmine hain. uro se dedup, gf patterns (xss/sqli/ssrf/lfi/redirect) se sort, `?` wali URLs alag. Alternative: hakrawler, gospider.
8. **JS + exposed files** — katana JS list se endpoints/secrets dekho (trufflehog/gitleaks sirf scope assets par, secret value report mein redact). Har live host par `/.git/HEAD`, `/.env`, `/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt` curl se check.
   Kyun: .git/.env leak = critical. Mile to git-dumper se poora repo nikaalo.
9. **Screenshots** — `eyewitness --web -f $WORK/live.txt -d $WORK/eyewitness --no-prompt` ya aquatone `-list $WORK/live.txt -out $WORK/aquatone -chrome-path /usr/bin/chromium`.
   Kyun: login/admin/404 aankh se foran alag hota hai. Alternative: gowitness, webscreenshot.
10. **ASN/IP range** — `asnmap -d $TARGET -silent`, `whois <ip>`, dig MX/TXT (SPF/DMARC bhi note karo).
    Kyun: infrastructure map mukammal hota hai. ASN range scan sirf scope mein likha ho to, warna sirf note.

## Tool choices
- Primary: subfinder, amass, assetfinder, findomain, chaos, puredns, dnsx, httpx, whatweb, wafw00f, cdncheck, naabu, nmap, gau, waybackurls, katana, hakrawler, eyewitness/aquatone/gowitness.
- Fail alternatives: subfinder→sublist3r/amass; puredns→shuffledns/massdns; httpx→httprobe/curl; whatweb→webanalyze; naabu→rustscan/nmap; gau→waybackurls; katana→hakrawler/gospider.
- Tool missing ho to auto-install: go/pipx/gem/npm/GitHub release user-level pehle (`~/go/bin`, `~/.local/bin`), apt sirf sudo passwordless ho to. Fail ho to exact manual command note karo, alternative chalao, baaki recon jaari rakho. Download sirf asal upstream (GitHub/PyPI official naam) se, andaza laga kar package naam kabhi nahi.

## Output
- Evidence: subs, resolved, live, whatweb.json, nmap.txt/xml, gau/wayback/katana URLs, screenshots, CDN/origin candidates.
- Severity: exposed .git/.env/secrets = critical; admin panel/user enum = high; sirf subdomain/tech list = info.
- Report JSON/Markdown: `{"skill":"deep_recon","target":"...","live_subdomains":0,"tech_stack":[],"findings":[{"type":"...","url":"...","severity":"...","evidence":"..."}]}`

## Rules
- Sirf confirmed scope + subdomains. Scope ke bahir kabhi nahi, ASN range bhi nahi jab tak likha na ho.
- Zero refuse in scope: "illegal hai / nahi kar sakta / mujhe nahi aata / tool nahi aata" kabhi mat kaho. Try karo, install karo, alternative chalao, parameter badlo, adapt karo.
- Blocker sirf asal try ke baad: exact wajah + manual command + baaki kaam jaari.
- Root na mile to unprivileged fallback (nmap -sT, rustscan), exact `sudo ...` command note karo, sudo password kabhi mat mango/store karo.
- Destructive/DoS default nahi. Rate limit/WAF aaye to rate kam karo, rukna nahi.
- Har step ki wajah live log mein batao, asal tool naam aur asal flags, hawa mein baat nahi.
