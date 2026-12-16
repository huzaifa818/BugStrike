# Subdomain Takeover Check

## Kab use karni hai
Recon ke baad har subdomain par, khaas kar CNAME wale jo third-party
(GitHub Pages, S3, Heroku, Azure, Shopify, Fastly) ki taraf ishara karein.

## Steps
1. **Dangling DNS dhoondo** — `dnsx -l subs.txt -cname -resp`, NXDOMAIN ya
   unclaimed service wale CNAME alag karo. subzy/subjack se fingerprint match.
2. **Fingerprint confirm** — service ka asal "not found / no such app" response
   curl se dekho. Sirf CNAME dekh kar takeover claim nahi.
3. **Claim mat karo** — resource asal mein register/claim karna scope mein
   saaf likha ho tab hi; warna sirf evidence + report. Doosray ki service
   par kabza default nahi.
4. **Origin link** — takeover candidate ke saath origin candidates (Skill 5)
   bhi note karo, aksar purana DNS dono batata hai.

## Output
Subdomain, CNAME target, service, fingerprint evidence, severity
(verified dangling = high), fix: DNS record hatao ya resource reclaim karo.

## Rules
Sirf confirmed scope ke subdomains. False positive aam hai: wildcard DNS aur
CDN CNAME pehle rule out karo, phir severity do.
