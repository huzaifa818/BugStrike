# Nmap Scan Planner and Parser

## Kab use karni hai
Server agent ke liye: ports/services ka sahi scan plan aur XML output ko
findings mein badalna. Blind full scan har jagah nahi.

## Steps
1. **Plan** — pehle naabu/rustscan top ports, phir nmap service detect sirf
   open ports par: `nmap -sV -T4 -n -Pn -p <open> -oX $WORK/nmap.xml`.
   Root ho to `-sS`, na ho to `--unprivileged -sT` fallback, rukna nahi.
2. **Scripts soch kar** — http-title, ssl-cert, banner; vuln scripts sirf
   scope/waqt ho to, har host par sab nahi.
3. **Parse XML** — host, port, service, version, banner table banao.
   Purani/EOL versions, exposed DB/Redis/Elastic, management panels flag karo.
4. **Verify** — har interesting service ko curl/manual connect se confirm,
   sirf version banner par CVE claim nahi. Nuclei tags technology ke hisaab se.
5. **Diff** — purane scan se compare: naya open port = note, band hua = note.

## Output
Service table, confirmed exposures with evidence, severity confirm ke baad,
fix: band karo, firewall, update, auth lagao.

## Rules
Sirf confirmed scope IPs/hosts. Rate/T4 se zyada aggressive sirf likha ho to.
Sudo password kabhi mat mango, exact manual command note karo.
