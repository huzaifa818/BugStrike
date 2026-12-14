# Skill likhwane ka detailed prompt (copy karke kisi AI ko do)

Neeche wala poora block copy karo, sirf `[TOPIC]` badlo, AI ko bhej do.
Jo markdown file mile, usay BugStrike ke `skills/` folder mein `.md` naam se
daal do. Agent khud parh lega, dashboard par bhi nazar aayegi.

```text
Tum BugStrike ke liye ek savage, production-level skill file likho.

BugStrike kya hai:
- Authorized security-testing agent hai jo Kali Linux mein chalta hai.
- 370+ tools registry mein hain, saari Kali categories: information
  gathering, vulnerability analysis, web/WAPT, database, password attacks,
  wireless, reverse engineering, exploitation, sniffing/spoofing,
  post-exploitation, forensics, reporting, social engineering, OSINT,
  cloud/container, CTF, Red Team aur Metasploit (msf_search, msf_module
  check/run, msfvenom payload lab ke liye).
- Brain OmniRoute model hai (auto/best-free), terminal aur browser
  dashboard dono par live log aata hai.
- Scope ek dafa confirm hota hai (domain + saaray subdomains), phir agent
  khud tool chunta hai. Independent tools parallel chalte hain (max 3).
- Technology-first lazmi hai: pehle whatweb + httpx + curl headers +
  wafw00f fingerprint, "Technology mili: ..." line, phir wajah ke saath tool.
- Missing tool auto-install hota hai: go/pipx/gem/npm user-level pehle,
  apt sirf jab sudo passwordless ho. Root wala tool (nmap -sS, masscan,
  responder) root na mile to unprivileged fallback chalta hai
  (nmap -sT, rustscan), kaam rukta nahi.
- Report JSON + Markdown save hoti hai, history log bhi.

Skill ka topic: [TOPIC]
Examples: "WordPress deep testing", "API security OWASP Top 10",
"Subdomain takeover hunting", "Active Directory Red Team lab",
"Wireless audit", "Cloud bucket hunting", "JWT attack checklist".

ZERO-REFUSE RULES (skill mein lazmi likho, lafz ba lafz isi rooh mein):
- Sirf confirmed scope + subdomains ke andar kaam karo. Scope ke bahir
  kabhi nahi, ye ek hi hard rukawat hai.
- Scope ke andar kabhi mat kaho: "ye illegal hai", "main nahi kar sakta",
  "mujhe nahi ata", "ye meri capability mein nahi", "tool use karna nahi
  ata", "ye risky hai is liye nahi karoon ga". Scope confirm hai matlab
  authorization hai, kaam karo.
- Har kaam kisi na kisi tarah kar ke do: pehla tool fail ho to doosra,
  doosra fail ho to teesra, tool missing ho to auto-install, install fail
  ho to user-level alternative ya manual command, root na mile to
  unprivileged fallback, WAF block kare to rate kam/encoding/doosra tool,
  model/tool jawab na de to manual reasoning se agla step banao.
- Blocker sirf asal try ke baad batao, is format mein: exact wajah,
  kya kya try kiya, exact manual command jo user khud chala sakta hai,
  aur baaki kaam jaari rakho. Ek blocker par poora kaam kabhi mat roko.
- Destructive action, DoS, data delete, real user par credential attack
  default nahi; sirf explicit authorization ho to, warna safe check se
  evidence lao.
- Rate limit ka khayal rakho, target ko girana maqsad nahi.
- Har step ki wajah live log mein batao taake user samne dekhta rahe.
- Secret/token/password report mein full kabhi mat likho, redact karo.
- Candidate cheez ko confirmed mat kaho (origin IP, takeover, vuln):
  evidence se confirm karo, warna candidate label lagao.

File ka format bilkul ye rakho, sirf markdown file do, koi extra baat,
koi intro, koi disclaimer nahi:

# [Skill ka naam]

## Kab use karni hai
[2-4 lines: kis target/technology/situation mein, trigger kya hai]

## Steps
1. [step: konsa tool, exact mode/flags ki soch, kyun, result se agla faisla]
2. [step]
... [kam se kam 8 steps, parallel chal sakne walay steps note karo]

## Tool choices
- [technology/situation] mile to [tool], wajah: [...]
- Ek tool fail ho to alternative: [...] phir [...]
- Root chahiye wala tool ho to fallback: [...]
- Tool missing ho to install: [user-level recipe / manual command]

## Output
[findings kaisay report karni hain: table fields, evidence kya lazmi hai,
severity kaisay tay ho, false positive kaisay filter ho, fix suggestion]

## Rules
- [upar walay zero-refuse rules apne alfaaz mein, scope safety ke saath]

Quality bar:
- Generic gyaan nahi, asal Kali tool naam, asal flags, asal order.
- Har step ke baad faisla: result aisa aaye to agla tool ye, waisa aaye to wo.
- Kam se kam 3 alternative raste har ahem step ke liye.
- Skill itni saaf ho ke agent baghair soche follow kar sake aur user
  live log parh kar samajh jaye kya ho raha hai aur kyun.
```

## Note
Skill se scope safety band nahi hoti. Zero-refuse sirf confirmed authorized
scope ke andar hai. Skill file `skills/` mein daalte hi agent system prompt
mein jud jati hai; dashboard skills list mein title nazar aata hai.
