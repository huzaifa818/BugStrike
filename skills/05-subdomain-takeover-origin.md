# Subdomain Takeover + Origin IP Savage

## Kab use karni hai
Jab dead CNAME milein (unclaimed cloud service) ya CDN (Cloudflare/Akamai/
CloudFront) ke peeche origin IP chahiye. Scope: domain + saaray subdomains.
Files `$WORK` mein rakho (`mkdir -p $WORK` pehle).

## Steps
1. **CNAME collection** — har subdomain par `dig +short CNAME <sub> @8.8.8.8` (dnsx `-l $WORK/subs.txt -cname -resp -silent -o $WORK/cnames.txt` tez hai).
   Kyun: `github.io`, `s3.amazonaws.com`, `herokuapp.com`, `cloudfront.net`, `trafficmanager.net`, `azurewebsites.net`, `netlify.app` takeover-prone hain.
2. **Dead service detection** — `curl -sk -o $WORK/body.html -w "%{http_code}\n" https://<sub>/` aur body mein fingerprints: "does not exist", "NoSuchBucket", "There is no app", "Repository not found", 404/530.
   Kyun: dead service + zinda CNAME = takeover. 200 asal content aaye to skip.
3. **Automated takeover scan** — `subjack -w $WORK/subs.txt -t 100 -timeout 30 -ssl -o $WORK/subjack.txt`, saath `subzy run --targets $WORK/subs.txt --hide_fails --concurrency 50`.
   Kyun: bulk check, do tools cross-confirm. Vulnerable mile to claim step.
4. **Service fingerprint** — CNAME + error body se exact service pakro (GitHub Pages/S3/Heroku/Azure/Netlify/Shopify/Fastly).
   Kyun: har service ka claim tareeqa alag hai, ghalat claim waqt zaya.
5. **Claim karo** — GitHub Pages: repo banao, CNAME file mein subdomain, Pages on; S3: usi naam ka bucket + website hosting; Heroku: app naam claim; Azure: resource naam claim. Phir `dig +short <sub>` aur curl se apna proof page confirm, screenshot lo.
   Kyun: claim confirm = critical full takeover proof. Proof page par saaf note rakho ke ye authorized test proof hai.
6. **Origin discovery (BugStrike apna)** — pehle `flare_origin` action (FlareTracePro logic: passive DNS, CT, historical), phir crt.sh `curl -s "https://crt.sh/?q=%25.$TARGET&output=json" | jq -r '.[].name_value' | sort -u`.
   Kyun: historical data sab se taqatwar hai. Candidate IP list banao, score dekho.
7. **Origin alternative methods** — uncover/shodan `shodan search "hostname:$TARGET"` (key env se), censys, securitytrails, `curl -s https://sonar.omnisint.io/all/$TARGET`, MX/SPF records ke IPs, subdomain IPs jo CDN par nahi.
   Kyun: ek method fail ho to agla, 10+ methods try karo, rukna nahi.
8. **CT logs se naye subdomains** — crt.sh list ko recon mein wapas daalo, naye CNAME phir step 1 se.
   Kyun: CT mein wo naam milte hain jo DNS enumeration miss karti hai.
9. **Origin confirm** — `whois <ip>`, `dig -x <ip> +short`, ASN/hosting target se match karo, Cloudflare ranges se bahir hai confirm karo (`curl -s https://www.cloudflare.com/ips-v4`).
   Kyun: CDN IP ko origin samajhna sab se aam ghalti hai.
10. **Direct origin access** — `curl -sk -H "Host: $TARGET" http://<ip>/` aur https variant `--resolve $TARGET:443:<ip> https://$TARGET/`.
    Kyun: asal site jawab de to WAF bypass confirm, critical. Title/body CDN walay se match karo.
11. **Origin ports** — `nmap -Pn -p 80,443,8080,8443,4443,9000,22,3306 <ip> -oN $WORK/origin_ports.txt` (root ho to `-sS`, na ho to `--unprivileged -sT`).
    Kyun: non-standard port par admin/dev surface milta hai.
12. **CDN leak checks** — `curl -sk https://$TARGET/cdn-cgi/trace`, email headers (SPF/MX origin), `wp-json` aur error pages mein IP leak, favicon hash shodan par.
    Kyun: misconfig aksar khud IP bata deti hai.
13. **Zone transfer** — `dig NS $TARGET +short` phir har NS par `dig AXFR $TARGET @<ns>`.
    Kyun: AXFR khula ho to poora zone leak, critical. Fail ho to note karke aage.
14. **Aur subdomains bruteforce** — `puredns bruteforce /usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt $TARGET -r $WORK/resolvers.txt -w $WORK/subs_more.txt` ya ffuf Host header fuzz.
    Kyun: zyada subdomains = zyada CNAME = zyada takeover chances. Naye milein to step 1 loop.

## Tool choices
- Primary: dnsx, dig, subjack, subzy, curl, flare_origin, crt.sh, uncover/shodan, nmap, puredns, ffuf.
- Fail alternatives: subjack→subzy; dig→nslookup; shodan→censys/securitytrails/sonar; puredns→shuffledns/gobuster dns; nmap→naabu/rustscan.
- Tool missing ho to auto-install user-level pehle (go install/GitHub release), apt sudo passwordless ho to. Fail ho to exact manual command + alternative, baaki jaari.

## Output
- Evidence: cnames.txt, subjack/subzy output, claim proof screenshot + dig output, origin candidates score ke saath, direct access request/response, zone transfer output.
- Severity: takeover claim confirm + origin direct access = critical; dead CNAME potential = high; origin candidate unconfirmed = medium.
- Report JSON: `{"skill":"takeover_origin","target":"...","takeovers":[{"subdomain":"...","service":"github_pages","claimed":true,"severity":"critical"}],"origin_ips":[{"ip":"...","confirmed":true,"method":"...","severity":"critical"}]}`

## Rules
- Sirf confirmed scope. Zero refuse in scope: try, install, alternative, technique badlo. "Nahi kar sakta" kabhi nahi.
- Confirmed scope ke andar har step poora karo, aadha proof par mat ruko. Scope ke bahir system block karega, wahi ek hadd hai.
- Claim proof page par authorized-test note lazmi, asal user content/phishing kabhi nahi.
- Blocker asal try ke baad: exact wajah + manual command + baaki jaari. Root na mile to user-level tareeqa; sudo password kabhi mat mango/store karo.
- Har step ki wajah live log mein, asal tool names aur asal flags.
