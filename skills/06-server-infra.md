# Skill 6: Server / Infra — Ports, Services, TLS, DNS, Email

## Kab use karni hai
Har engagement mein, website ke saath saath. Server agent coordinator se ye kaam leta hai: ports/services, SSH/FTP/SMTP/DB exposure, TLS/certificate, DNS records, email SPF/DKIM/DMARC. OWASP A02 (Cryptographic Failures) aur A05 (Security Misconfiguration) coverage yahi se aati hai.

## Steps
1. **Port/service scan** — `nmap -sV` top ports (21,22,23,25,53,80,110,143,443,445,993,995,3306,3389,5432,6379,8080,8443,27017). Kyun: SSH/FTP/DB/RDP khula ho to alag attack surface. Result: open service + version blackboard par, purana version = A06 finding.
2. **TLS check** — `sslscan host:443` ya `testssl.sh`. Kyun: purana TLS, weak cipher, expired/self-signed cert = A02. Result: TLS 1.0/1.1 ya expired cert finding, doosray tool se verify.
3. **DNS records** — `dig A/AAAA/MX/TXT/NS/CAA host`, zone transfer try `dig AXFR @ns host`. Kyun: misconfig, takeover surface, internal naam leak.
4. **SPF** — `dig TXT host` mein `v=spf1 ... -all` hona chahiye. Missing ya `+all`/`?all` = email spoofing risk, A05 finding.
5. **DMARC** — `dig TXT _dmarc.host`, policy `p=reject` best, `p=none` kamzor, missing = finding.
6. **DKIM** — `dig TXT default._domainkey.host` aur aam selectors (google, selector1, selector2, mail). Missing selector pehle doosray selectors try karo, phir finding.
7. **Mail services** — SMTP/POP3/IMAP banner, open relay check sirf confirmed scope mein, STARTTLS hai ya nahi.
8. **DB/cache exposure** — MySQL 3306, PostgreSQL 5432, Redis 6379, MongoDB 27017, Elasticsearch 9200 internet par khulay hon to high finding, version/auth check.
9. **Banner/version** — har service ka version CVE se match karo (searchsploit/nuclei), outdated = A06.
10. **Verify** — har finding doosray tareeqay se re-verify (doosra tool/manual), warna unverified/potential mark, severity confirm nahi.

## Tool choices
- Primary: nmap, sslscan, dig, whois, nuclei, curl
- Alternatives: masscan/rustscan (ports), testssl.sh/sslyze (TLS), dnsrecon/dnsenum (DNS), checkdmarc (email), enum4linux (SMB)

## Output
- Evidence: open ports/services list, TLS report, DNS/SPF/DKIM/DMARC records
- Severity: DB/Redis bina auth khula = critical/high; expired cert/weak TLS = medium; SPF/DMARC missing = medium (spoofing)
- Har finding OWASP map ke saath blackboard + domain memory mein

## Rules
- Confirmed scope ke andar zero refuse: tool install karo, alternative try karo, rukna nahi.
- Scope ke bahir system block karta hai, wahi ek hadd hai.
- False positive check lazmi: doosra source verify kare to hi confirmed.
- Har step ki wajah live log mein, agent ka naam ke saath.
