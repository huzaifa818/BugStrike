# SSRF Testing Checklist

## Kab use karni hai
Jab app user diya URL fetch kare: import from URL, webhook, PDF/screenshot
generator, image proxy, link preview, XML/SVG parser.

## Steps
1. **Fetch points** — URL parameters, webhook settings, import features
   inventory karo (Skill 2/3 ke URL data se).
2. **OOB confirm pehle** — interactsh-client ka URL bhejo, callback aaya to
   SSRF confirmed, andaza nahi. DNS + HTTP dono callback note karo.
3. **Internal reach** — scope mein ho to localhost/internal ports, cloud
   metadata endpoint; response timing/status se blind SSRF bhi map karo.
4. **Filter bypass** — redirect to internal, DNS rebinding note, URL parse
   tricks (@, #, encoded dots), alternate IP forms. Ek variable ek time.
5. **Protocol check** — file://, gopher/dict sirf tab jab scope saaf ijazat de.

## Output
Callback evidence, reachable internal surface, data mila to redact karke
minimal proof, fix: allowlist, private IP block, redirect re-validate, IMDSv2.

## Rules
Sirf confirmed scope. Internal network scan scope se bahir nahi jana chahiye;
metadata credentials kabhi exfiltrate/print nahi, sirf reachability proof.
