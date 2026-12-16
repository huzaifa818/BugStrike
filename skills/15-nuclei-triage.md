# Nuclei Finding Triage

## Kab use karni hai
Har nuclei run ke baad. Template hit finding nahi hota, pehle verify,
phir severity. False positive report mein nahi jayega.

## Steps
1. **Group karo** — template id, severity, host ke hisaab se. Duplicates aur
   ek hi root cause wale hits merge karo.
2. **Manual confirm** — har critical/high ko curl se dobara reproduce karo:
   asal status/body/matcher evidence. WAF block page ko vuln mat samjho.
3. **Baseline compare** — random path/param par wahi response aata hai to
   false positive. Soft-404 aur SPA catch-all khaas tor par check karo.
4. **Impact check** — data mila, auth bypass hua, ya sirf version/banner hai?
   Severity impact se, template ke label se nahi.
5. **Unverified alag** — confirm na ho to `unverified/potential` likho,
   wajah ke saath, chhupao mat aur confirm bhi mat kaho.

## Output
Confirmed findings evidence ke saath, false positives ki list wajah ke saath,
coverage: kitne templates/hosts chale. Coordinator doosray agent se re-verify karaye.

## Rules
Sirf confirmed scope. Rate limit rakho, WAF aaye to rate kam karo, rukna nahi.
