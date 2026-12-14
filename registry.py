"""Tool registry: 300+ security tools (full Kali categories + WAPT + Red Team + Metasploit) with install recipes.

Each entry: name -> {binary, category, install: (method, package), desc}
Methods: apt (Kali package), go (go install path), pipx, gem, npm, manual.
Auto-install tries user-level methods first; apt uses sudo -n and reports
honestly if a password is needed instead of refusing the whole task.
"""
import asyncio
import os
import shutil

import config

# (name, binary, category, method, package, desc)
_TOOLS = [
    # Network reconnaissance & scanning
    ("nmap","nmap","network","apt","nmap","Port scanning, service/OS detection, NSE scripts"),
    ("rustscan","rustscan","network","apt","rustscan","Ultra-fast port scanner"),
    ("masscan","masscan","network","apt","masscan","Internet-scale port scanning"),
    ("autorecon","autorecon","network","pipx","autorecon","Automated reconnaissance"),
    ("amass","amass","network","apt","amass","Subdomain enumeration and OSINT"),
    ("subfinder","subfinder","network","go","github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest","Passive subdomain discovery"),
    ("fierce","fierce","network","apt","fierce","DNS reconnaissance"),
    ("dnsenum","dnsenum","network","apt","dnsenum","DNS enumeration"),
    ("theharvester","theHarvester","network","apt","theharvester","Email/subdomain harvesting"),
    ("arp-scan","arp-scan","network","apt","arp-scan","ARP network discovery"),
    ("nbtscan","nbtscan","network","apt","nbtscan","NetBIOS scanning"),
    ("rpcclient","rpcclient","network","apt","smbclient","RPC enumeration"),
    ("enum4linux","enum4linux","network","apt","enum4linux","SMB enumeration"),
    ("enum4linux-ng","enum4linux-ng","network","apt","enum4linux-ng","Advanced SMB enumeration"),
    ("smbmap","smbmap","network","apt","smbmap","SMB share enumeration"),
    ("responder","responder","network","apt","responder","LLMNR/NBT-NS poisoner (lab/authorized only)"),
    ("netexec","netexec","network","apt","netexec","Network service exploitation framework"),
    ("naabu","naabu","network","go","github.com/projectdiscovery/naabu/v2/cmd/naabu@latest","Fast port scanner"),
    ("dnsx","dnsx","network","go","github.com/projectdiscovery/dnsx/cmd/dnsx@latest","DNS toolkit"),
    ("shuffledns","shuffledns","network","go","github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest","DNS bruteforce resolver"),
    ("puredns","puredns","network","go","github.com/d3mondev/puredns/v2@latest","Fast DNS resolver/bruteforce"),
    ("massdns","massdns","network","apt","massdns","High-performance DNS resolver"),
    ("findomain","findomain","network","github","https://github.com/Findomain/Findomain/releases/download/9.0.4/findomain-linux.zip","Subdomain discovery"),
    ("assetfinder","assetfinder","network","go","github.com/tomnomnom/assetfinder@latest","Subdomain discovery"),
    ("asnmap","asnmap","network","go","github.com/projectdiscovery/asnmap/cmd/asnmap@latest","ASN mapping"),
    ("tlsx","tlsx","network","go","github.com/projectdiscovery/tlsx/cmd/tlsx@latest","TLS data collection"),
    ("alterx","alterx","network","go","github.com/projectdiscovery/alterx/cmd/alterx@latest","Subdomain permutation"),
    ("httprobe","httprobe","network","go","github.com/tomnomnom/httprobe@latest","HTTP probing"),
    ("tshark","tshark","network","apt","tshark","Packet capture analysis"),
    ("tcpdump","tcpdump","network","apt","tcpdump","Packet capture"),
    ("bettercap","bettercap","network","apt","bettercap","Network attack/monitoring framework"),
    ("snmpwalk","snmpwalk","network","apt","snmp","SNMP enumeration"),
    ("onesixtyone","onesixtyone","network","apt","onesixtyone","SNMP community bruteforce"),
    ("ldapsearch","ldapsearch","network","apt","ldap-utils","LDAP enumeration"),
    ("kerbrute","kerbrute","network","go","github.com/ropnop/kerbrute@latest","Kerberos user enumeration"),
    ("certipy","certipy","network","pipx","certipy-ad","AD CS enumeration"),
    ("bloodhound","bloodhound","network","apt","bloodhound","AD attack path analysis"),
    ("impacket","impacket-secretsdump","network","pipx","impacket","Windows protocol toolkit"),
    # Web application security
    ("gobuster","gobuster","web","apt","gobuster","Directory/DNS enumeration"),
    ("dirsearch","dirsearch","web","pipx","dirsearch","Directory/file discovery"),
    ("feroxbuster","feroxbuster","web","apt","feroxbuster","Recursive content discovery"),
    ("ffuf","ffuf","web","apt","ffuf","Web fuzzer"),
    ("dirb","dirb","web","apt","dirb","Web content scanner"),
    ("httpx","httpx","web","go","github.com/projectdiscovery/httpx/cmd/httpx@latest","HTTP probing/tech detection"),
    ("katana","katana","web","go","github.com/projectdiscovery/katana/cmd/katana@latest","Crawling with JS support"),
    ("hakrawler","hakrawler","web","go","github.com/hakluke/hakrawler@latest","Endpoint discovery crawler"),
    ("gau","gau","web","go","github.com/lc/gau/v2/cmd/gau@latest","Historical URLs"),
    ("waybackurls","waybackurls","web","go","github.com/tomnomnom/waybackurls@latest","Wayback URL discovery"),
    ("nuclei","nuclei","web","go","github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest","Template vulnerability scanner"),
    ("nikto","nikto","web","apt","nikto","Web server scanner"),
    ("sqlmap","sqlmap","web","apt","sqlmap","SQL injection testing"),
    ("wpscan","wpscan","web","gem","wpscan","WordPress scanner"),
    ("arjun","arjun","web","pipx","arjun","HTTP parameter discovery"),
    ("paramspider","paramspider","web","pipx","paramspider","Parameter mining from archives"),
    ("x8","x8","web","manual","","Hidden parameter discovery"),
    ("jaeles","jaeles","web","go","github.com/jaeles-project/jaeles@latest","Signature vulnerability scanner"),
    ("dalfox","dalfox","web","go","github.com/hahwul/dalfox/v2@latest","XSS scanner"),
    ("wafw00f","wafw00f","web","apt","wafw00f","WAF fingerprinting"),
    ("testssl","testssl.sh","web","apt","testssl.sh","TLS configuration testing"),
    ("sslscan","sslscan","web","apt","sslscan","TLS cipher enumeration"),
    ("sslyze","sslyze","web","pipx","sslyze","TLS analyzer"),
    ("anew","anew","web","go","github.com/tomnomnom/anew@latest","Append new lines utility"),
    ("qsreplace","qsreplace","web","go","github.com/tomnomnom/qsreplace@latest","Query string replacement"),
    ("uro","uro","web","pipx","uro","URL filtering/dedup"),
    ("whatweb","whatweb","web","apt","whatweb","Technology fingerprinting"),
    ("jwt-tool","jwt_tool","web","pipx","jwt-tool","JWT testing"),
    ("wfuzz","wfuzz","web","apt","wfuzz","Web fuzzer"),
    ("commix","commix","web","apt","commix","Command injection testing"),
    ("nosqlmap","nosqlmap","web","manual","","NoSQL injection testing"),
    ("tplmap","tplmap","web","manual","","SSTI testing"),
    ("xsstrike","xsstrike","web","manual","","XSS scanner"),
    ("wapiti","wapiti","web","apt","wapiti","Web vulnerability scanner"),
    ("zaproxy","zaproxy","web","apt","zaproxy","OWASP ZAP scanner"),
    ("burpsuite","burpsuite","web","apt","burpsuite","Burp Suite proxy/scanner"),
    ("mitmproxy","mitmproxy","web","apt","mitmproxy","Intercepting proxy"),
    ("gowitness","gowitness","web","go","github.com/sensepost/gowitness@latest","Website screenshots"),
    ("aquatone","aquatone","web","github","https://github.com/michenriksen/aquatone/releases/download/v1.7.0/aquatone_linux_amd64_1.7.0.zip","Visual host inspection"),
    ("corsy","corsy","web","manual","","CORS misconfiguration checker"),
    ("smuggler","smuggler","web","manual","","HTTP request smuggling checker"),
    ("gf","gf","web","go","github.com/tomnomnom/gf@latest","Grep pattern wrapper"),
    ("uncover","uncover","web","go","github.com/projectdiscovery/uncover/cmd/uncover@latest","Search engine host discovery"),
    ("interactsh-client","interactsh-client","web","go","github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest","OOB interaction server client"),
    ("notify","notify","web","go","github.com/projectdiscovery/notify/cmd/notify@latest","Notifications"),
    ("chaos","chaos","web","go","github.com/projectdiscovery/chaos-client/cmd/chaos@latest","Chaos dataset subdomains"),
    # Authentication & password
    ("hydra","hydra","auth","apt","hydra","Network login cracker"),
    ("john","john","auth","apt","john","Password hash cracking"),
    ("hashcat","hashcat","auth","apt","hashcat","GPU password recovery"),
    ("medusa","medusa","auth","apt","medusa","Login brute-forcer"),
    ("patator","patator","auth","apt","patator","Multi-purpose brute-forcer"),
    ("evil-winrm","evil-winrm","auth","gem","evil-winrm","WinRM shell"),
    ("hash-identifier","hash-identifier","auth","apt","hash-identifier","Hash type identification"),
    ("hashid","hashid","auth","apt","hashid","Hash identification"),
    ("ophcrack","ophcrack","auth","apt","ophcrack","Rainbow table cracker"),
    ("crackmapexec","crackmapexec","auth","apt","crackmapexec","Network pentest framework (legacy)"),
    ("mimikatz","mimikatz","auth","manual","","Windows credential tool (Windows only)"),
    ("cewl","cewl","auth","apt","cewl","Custom wordlist generator"),
    ("crunch","crunch","auth","apt","crunch","Wordlist generator"),
    # Binary analysis & reverse engineering
    ("gdb","gdb","binary","apt","gdb","Debugger"),
    ("radare2","r2","binary","apt","radare2","Reverse engineering framework"),
    ("ghidra","ghidra","binary","apt","ghidra","Reverse engineering suite"),
    ("binwalk","binwalk","binary","apt","binwalk","Firmware analysis"),
    ("ropgadget","ROPgadget","binary","pipx","ropgadget","ROP gadget finder"),
    ("ropper","ropper","binary","pipx","ropper","ROP gadget finder"),
    ("one-gadget","one_gadget","binary","gem","one_gadget","One-shot RCE gadgets"),
    ("checksec","checksec","binary","apt","checksec","Binary security checker"),
    ("strings","strings","binary","apt","binutils","String extraction"),
    ("objdump","objdump","binary","apt","binutils","Object disassembly"),
    ("readelf","readelf","binary","apt","binutils","ELF analysis"),
    ("xxd","xxd","binary","apt","xxd","Hex dump"),
    ("pwntools","pwn","binary","pipx","pwntools","CTF/exploit framework"),
    ("angr","angr","binary","pipx","angr","Symbolic execution"),
    ("pwninit","pwninit","binary","manual","","Binary exploitation setup"),
    ("volatility3","vol","binary","pipx","volatility3","Memory forensics"),
    ("msfvenom","msfvenom","binary","apt","metasploit-framework","Payload generator"),
    ("msfconsole","msfconsole","binary","apt","metasploit-framework","Metasploit console"),
    ("upx","upx","binary","apt","upx-ucl","Executable packer"),
    ("ltrace","ltrace","binary","apt","ltrace","Library call tracing"),
    ("strace","strace","binary","apt","strace","Syscall tracing"),
    ("cutter","cutter","binary","manual","","Reverse engineering GUI"),
    ("rizin","rizin","binary","apt","rizin-cutter","Reverse engineering framework"),
    # Cloud & container
    ("prowler","prowler","cloud","pipx","prowler","Cloud security assessment"),
    ("scoutsuite","scout","cloud","pipx","scoutsuite","Multi-cloud auditing"),
    ("cloudmapper","cloudmapper","cloud","manual","","AWS network visualization"),
    ("pacu","pacu","cloud","pipx","pacu","AWS exploitation framework"),
    ("trivy","trivy","cloud","apt","trivy","Container/IaC scanner"),
    ("clair","clair","cloud","manual","","Container vulnerability analysis"),
    ("kube-hunter","kube-hunter","cloud","pipx","kube-hunter","Kubernetes pentesting"),
    ("kube-bench","kube-bench","cloud","manual","","CIS Kubernetes benchmark"),
    ("checkov","checkov","cloud","pipx","checkov","IaC security scanning"),
    ("terrascan","terrascan","cloud","manual","","IaC policy scanning"),
    ("cloudsploit","cloudsploit","cloud","npm","cloudsploit","Cloud security scanning"),
    ("awscli","aws","cloud","apt","awscli","AWS CLI"),
    ("azure-cli","az","cloud","manual","","Azure CLI"),
    ("gcloud","gcloud","cloud","manual","","Google Cloud CLI"),
    ("kubectl","kubectl","cloud","apt","kubernetes-client","Kubernetes CLI"),
    ("helm","helm","cloud","apt","helm","Kubernetes package manager"),
    ("opa","opa","cloud","manual","","Policy engine"),
    ("docker","docker","cloud","apt","docker.io","Container runtime CLI"),
    ("hadolint","hadolint","cloud","manual","","Dockerfile linter"),
    ("snyk","snyk","cloud","npm","snyk","Dependency/container scanning"),
    # CTF & forensics
    ("foremost","foremost","ctf","apt","foremost","File carving"),
    ("photorec","photorec","ctf","apt","testdisk","File recovery"),
    ("testdisk","testdisk","ctf","apt","testdisk","Partition recovery"),
    ("steghide","steghide","ctf","apt","steghide","Steganography"),
    ("zsteg","zsteg","ctf","gem","zsteg","PNG/BMP steg detection"),
    ("outguess","outguess","ctf","apt","outguess","JPEG steganography"),
    ("exiftool","exiftool","ctf","apt","libimage-exiftool-perl","Metadata reader"),
    ("scalpel","scalpel","ctf","apt","scalpel","File carving"),
    ("bulk-extractor","bulk_extractor","ctf","apt","bulk-extractor","Forensic extraction"),
    ("autopsy","autopsy","ctf","apt","autopsy","Forensics platform"),
    ("sleuthkit","fls","ctf","apt","sleuthkit","Forensics toolkit"),
    ("stegsolve","stegsolve","ctf","manual","","Steganography analysis"),
    ("cyberchef","cyberchef","ctf","manual","","Encoding/encryption toolkit (web)"),
    ("rsactftool","RsaCtfTool","ctf","manual","","RSA attacks"),
    ("factordb","factordb","ctf","manual","","Factorization lookup"),
    # Bug bounty & OSINT
    ("hakcheckurl","hakcheckurl","osint","go","github.com/hakluke/hakcheckurl@latest","URL status checker"),
    ("subjack","subjack","osint","go","github.com/haccer/subjack@latest","Subdomain takeover checker"),
    ("sherlock","sherlock","osint","pipx","sherlock-project","Username investigation"),
    ("social-analyzer","social-analyzer","osint","pipx","social-analyzer","Social media OSINT"),
    ("recon-ng","recon-ng","osint","apt","recon-ng","Recon framework"),
    ("maltego","maltego","osint","apt","maltego","Link analysis"),
    ("spiderfoot","spiderfoot","osint","apt","spiderfoot","OSINT automation"),
    ("shodan","shodan","osint","pipx","shodan","Shodan CLI"),
    ("censys","censys","osint","pipx","censys","Censys CLI"),
    ("trufflehog","trufflehog","osint","apt","trufflehog","Secret scanning"),
    ("gitleaks","gitleaks","osint","apt","gitleaks","Git secret scanning"),
    ("gitrob","gitrob","osint","manual","","GitHub secret scanning"),
    ("whois","whois","osint","apt","whois","WHOIS lookup"),
    ("dig","dig","osint","apt","dnsutils","DNS lookup"),
    ("curl","curl","osint","apt","curl","HTTP client"),
    ("wget","wget","osint","apt","wget","Downloader"),
    ("jq","jq","osint","apt","jq","JSON processor"),
    ("git","git","osint","apt","git","Version control"),
]

# ---- Expansion: full Kali categories + WAPT + Red Team + Metasploit ----
_TOOLS += [
    ('xsser', 'xsser', 'wapt', 'apt', 'xsser', 'XSS framework'),
    ('weevely', 'weevely', 'wapt', 'apt', 'weevely', 'PHP web shell manager (authorized lab)'),
    ('cadaver', 'cadaver', 'wapt', 'apt', 'cadaver', 'WebDAV client'),
    ('davtest', 'davtest', 'wapt', 'apt', 'davtest', 'WebDAV testing'),
    ('skipfish', 'skipfish', 'wapt', 'apt', 'skipfish', 'Web app scanner'),
    ('uniscan', 'uniscan', 'wapt', 'apt', 'uniscan', 'Web vulnerability scanner'),
    ('arachni', 'arachni', 'wapt', 'manual', '', 'Web scanner framework'),
    ('joomscan', 'joomscan', 'wapt', 'apt', 'joomscan', 'Joomla scanner'),
    ('droopescan', 'droopescan', 'wapt', 'pipx', 'droopescan', 'CMS scanner Drupal/SilverStripe'),
    ('cmsmap', 'cmsmap', 'wapt', 'manual', '', 'CMS scanner'),
    ('plecost', 'plecost', 'wapt', 'manual', '', 'WordPress fingerprinter'),
    ('grabber', 'grabber', 'wapt', 'apt', 'grabber', 'Web app scanner'),
    ('webshells', 'webshells', 'wapt', 'apt', 'webshells', 'Web shell collection (lab)'),
    ('wafninja', 'wafninja', 'wapt', 'manual', '', 'WAF bypass testing'),
    ('bypass-url-parser', 'bypass-url-parser', 'wapt', 'pipx', 'bypass-url-parser', '403 bypass URL parsing'),
    ('nomore403', 'nomore403', 'wapt', 'go', 'github.com/devploit/nomore403@latest', '403 bypass tool'),
    ('graphw00f', 'graphw00f', 'wapt', 'manual', '', 'GraphQL fingerprinting'),
    ('clairvoyance', 'clairvoyance', 'wapt', 'pipx', 'clairvoyance', 'GraphQL schema recovery'),
    ('inql', 'inql', 'wapt', 'manual', '', 'GraphQL pentest Burp extension companion'),
    ('kiterunner', 'kr', 'wapt', 'go', 'github.com/assetnote/kiterunner/cmd/kr@latest', 'API route bruteforce'),
    ('ffuf-postdata', 'ffuf', 'wapt', 'apt', 'ffuf', 'FFUF POST fuzzing (alias entry)'),
    ('feroxbuster-wapt', 'feroxbuster', 'wapt', 'apt', 'feroxbuster', 'Recursive discovery WAPT'),
    ('oscanner', 'oscanner', 'database', 'apt', 'oscanner', 'Oracle scanner'),
    ('sidguesser', 'sidguesser', 'database', 'apt', 'sidguesser', 'Oracle SID guesser'),
    ('tnscmd10g', 'tnscmd10g', 'database', 'apt', 'tnscmd10g', 'Oracle TNS tool'),
    ('sqlninja', 'sqlninja', 'database', 'apt', 'sqlninja', 'SQL Server injection'),
    ('bbqsql', 'bbqsql', 'database', 'apt', 'bbqsql', 'Blind SQL injection'),
    ('jsql', 'jsql', 'database', 'apt', 'jsql-injection', 'Java SQL injection'),
    ('mdb-sql', 'mdb-sql', 'database', 'apt', 'mdbtools', 'Access DB SQL'),
    ('sqldict', 'sqldict', 'database', 'apt', 'sqldict', 'SQL password dictionary attack'),
    ('sqlsus', 'sqlsus', 'database', 'apt', 'sqlsus', 'MySQL injection'),
    ('dbpwaudit', 'dbpwaudit', 'database', 'apt', 'dbpwaudit', 'DB password audit'),
    ('hexorbase', 'hexorbase', 'database', 'apt', 'hexorbase', 'Database admin/audit'),
    ('openvas', 'openvas', 'vuln', 'apt', 'openvas', 'Greenbone vulnerability scanner'),
    ('gvm', 'gvm', 'vuln', 'apt', 'gvm', 'Greenbone Vulnerability Management'),
    ('lynis', 'lynis', 'vuln', 'apt', 'lynis', 'System audit hardening'),
    ('unix-privesc-check', 'unix-privesc-check', 'vuln', 'apt', 'unix-privesc-check', 'Privilege escalation check'),
    ('legion', 'legion', 'vuln', 'apt', 'legion', 'Network pentest framework'),
    ('searchsploit', 'searchsploit', 'vuln', 'apt', 'exploitdb', 'Exploit-DB search'),
    ('exploitdb', 'searchsploit', 'vuln', 'apt', 'exploitdb', 'Exploit database'),
    ('routersploit', 'rsf.py', 'vuln', 'manual', '', 'Router exploitation framework'),
    ('vulscan', 'vulscan', 'vuln', 'manual', '', 'Nmap vulscan script'),
    ('dmitry', 'dmitry', 'info', 'apt', 'dmitry', 'Deepmagic info gathering'),
    ('ike-scan', 'ike-scan', 'info', 'apt', 'ike-scan', 'IPsec VPN scanner'),
    ('netdiscover', 'netdiscover', 'info', 'apt', 'netdiscover', 'ARP discovery'),
    ('p0f', 'p0f', 'info', 'apt', 'p0f', 'Passive OS fingerprint'),
    ('urlcrazy', 'urlcrazy', 'info', 'apt', 'urlcrazy', 'Typosquat domain checker'),
    ('dnsrecon', 'dnsrecon', 'info', 'apt', 'dnsrecon', 'DNS enumeration'),
    ('dnswalk', 'dnswalk', 'info', 'apt', 'dnswalk', 'DNS zone walk'),
    ('dnsmap', 'dnsmap', 'info', 'apt', 'dnsmap', 'DNS bruteforce'),
    ('lbd', 'lbd', 'info', 'apt', 'lbd', 'Load balancer detector'),
    ('miranda', 'miranda', 'info', 'apt', 'miranda', 'UPnP enumeration'),
    ('smtp-user-enum', 'smtp-user-enum', 'info', 'apt', 'smtp-user-enum', 'SMTP user enumeration'),
    ('snmp-check', 'snmp-check', 'info', 'apt', 'snmp-check', 'SNMP enumeration'),
    ('ssldump', 'ssldump', 'info', 'apt', 'ssldump', 'SSL traffic analyzer'),
    ('unicornscan', 'unicornscan', 'info', 'apt', 'unicornscan', 'Async port scanner'),
    ('xprobe2', 'xprobe2', 'info', 'apt', 'xprobe2', 'OS fingerprint'),
    ('zenmap', 'zenmap', 'info', 'apt', 'zenmap', 'Nmap GUI'),
    ('hping3', 'hping3', 'info', 'apt', 'hping3', 'Packet crafting'),
    ('fping', 'fping', 'info', 'apt', 'fping', 'Ping sweep'),
    ('ncat', 'ncat', 'info', 'apt', 'ncat', 'Netcat improved'),
    ('socat', 'socat', 'info', 'apt', 'socat', 'Socket relay'),
    ('proxychains', 'proxychains4', 'info', 'apt', 'proxychains4', 'Proxy chaining'),
    ('tor', 'tor', 'info', 'apt', 'tor', 'Tor client'),
    ('enumiax', 'enumiax', 'info', 'apt', 'enumiax', 'IAX enumeration'),
    ('intrace', 'intrace', 'info', 'apt', 'intrace', 'Traceroute via TCP'),
    ('thc-ipv6', 'alive6', 'info', 'apt', 'thc-ipv6', 'IPv6 attack toolkit'),
    ('aircrack-ng', 'aircrack-ng', 'wireless', 'apt', 'aircrack-ng', 'WiFi cracking suite'),
    ('airgeddon', 'airgeddon', 'wireless', 'apt', 'airgeddon', 'WiFi audit script'),
    ('asleap', 'asleap', 'wireless', 'apt', 'asleap', 'LEAP password cracker'),
    ('bully', 'bully', 'wireless', 'apt', 'bully', 'WPS bruteforce'),
    ('cowpatty', 'cowpatty', 'wireless', 'apt', 'cowpatty', 'WPA dictionary attack'),
    ('eapmd5pass', 'eapmd5pass', 'wireless', 'apt', 'eapmd5pass', 'EAP-MD5 cracker'),
    ('fern-wifi-cracker', 'fern-wifi-cracker', 'wireless', 'apt', 'fern-wifi-cracker', 'WiFi cracker GUI'),
    ('hostapd-wpe', 'hostapd-wpe', 'wireless', 'apt', 'hostapd-wpe', 'Rogue AP enterprise'),
    ('kismet', 'kismet', 'wireless', 'apt', 'kismet', 'Wireless detector'),
    ('mdk4', 'mdk4', 'wireless', 'apt', 'mdk4', 'WiFi DoS/testing (lab)'),
    ('pixiewps', 'pixiewps', 'wireless', 'apt', 'pixiewps', 'WPS pixie dust'),
    ('reaver', 'reaver', 'wireless', 'apt', 'reaver', 'WPS attack'),
    ('wifite', 'wifite', 'wireless', 'apt', 'wifite', 'Automated WiFi audit'),
    ('pyrit', 'pyrit', 'wireless', 'apt', 'pyrit', 'WPA precomputation'),
    ('wifiphisher', 'wifiphisher', 'wireless', 'apt', 'wifiphisher', 'Rogue AP phishing (lab)'),
    ('bluelog', 'bluelog', 'wireless', 'apt', 'bluelog', 'Bluetooth scanner'),
    ('blueranger', 'blueranger', 'wireless', 'apt', 'blueranger', 'Bluetooth ranger'),
    ('crackle', 'crackle', 'wireless', 'apt', 'crackle', 'BLE cracker'),
    ('killerbee', 'killerbee', 'wireless', 'apt', 'killerbee', 'ZigBee framework'),
    ('mfoc', 'mfoc', 'wireless', 'apt', 'mfoc', 'MIFARE cracker'),
    ('mfterm', 'mfterm', 'wireless', 'apt', 'mfterm', 'MIFARE terminal'),
    ('multimon-ng', 'multimon-ng', 'wireless', 'apt', 'multimon-ng', 'Radio decoder'),
    ('rfkill', 'rfkill', 'wireless', 'apt', 'rfkill', 'RF kill switch'),
    ('spooftooph', 'spooftooph', 'wireless', 'apt', 'spooftooph', 'Bluetooth spoofing'),
    ('metasploit-framework', 'msfconsole', 'metasploit', 'apt', 'metasploit-framework', 'Metasploit Framework'),
    ('msfdb', 'msfdb', 'metasploit', 'apt', 'metasploit-framework', 'Metasploit database'),
    ('msfrpcd', 'msfrpcd', 'metasploit', 'apt', 'metasploit-framework', 'Metasploit RPC daemon'),
    ('msfpc', 'msfpc', 'metasploit', 'apt', 'msfpc', 'MSF payload creator'),
    ('armitage', 'armitage', 'metasploit', 'apt', 'armitage', 'Metasploit GUI'),
    ('beef-xss', 'beef-xss', 'exploitation', 'apt', 'beef-xss', 'Browser exploitation framework'),
    ('setoolkit', 'setoolkit', 'social', 'apt', 'set', 'Social Engineer Toolkit (lab)'),
    ('king-phisher', 'king-phisher', 'social', 'apt', 'king-phisher', 'Phishing campaign tool (lab)'),
    ('gophish', 'gophish', 'social', 'manual', '', 'Phishing simulation (lab)'),
    ('evilginx', 'evilginx', 'social', 'manual', '', 'AiTM phishing framework (lab)'),
    ('cisco-auditing-tool', 'CAT', 'exploitation', 'apt', 'cisco-auditing-tool', 'Cisco auditing'),
    ('cisco-torch', 'cisco-torch', 'exploitation', 'apt', 'cisco-torch', 'Cisco scanner'),
    ('jboss-autopwn', 'jboss-autopwn', 'exploitation', 'apt', 'jboss-autopwn', 'JBoss exploitation'),
    ('linux-exploit-suggester', 'linux-exploit-suggester', 'exploitation', 'apt', 'linux-exploit-suggester', 'Kernel exploit suggester'),
    ('shellnoob', 'shellnoob', 'exploitation', 'apt', 'shellnoob', 'Shellcode helper'),
    ('termineter', 'termineter', 'exploitation', 'apt', 'termineter', 'Smart meter testing'),
    ('websploit', 'websploit', 'exploitation', 'apt', 'websploit', 'Web exploitation framework'),
    ('winexe', 'winexe', 'exploitation', 'apt', 'winexe', 'Windows remote exec'),
    ('sliver', 'sliver', 'redteam', 'manual', '', 'C2 framework (authorized lab)'),
    ('havoc', 'havoc', 'redteam', 'manual', '', 'C2 framework (authorized lab)'),
    ('mythic', 'mythic', 'redteam', 'manual', '', 'C2 framework (authorized lab)'),
    ('powershell-empire', 'powershell-empire', 'redteam', 'apt', 'powershell-empire', 'Empire C2 (lab)'),
    ('starkiller', 'starkiller', 'redteam', 'apt', 'starkiller', 'Empire GUI'),
    ('sharphound', 'sharphound', 'redteam', 'manual', '', 'BloodHound collector'),
    ('rubeus', 'Rubeus', 'redteam', 'manual', '', 'Kerberos tool (lab)'),
    ('ligolo-ng', 'ligolo-proxy', 'redteam', 'go', 'github.com/nicocha30/ligolo-ng/cmd/proxy@latest', 'Ligolo tunneling proxy'),
    ('chisel', 'chisel', 'redteam', 'go', 'github.com/jpillora/chisel@latest', 'TCP tunnel'),
    ('frp', 'frpc', 'redteam', 'manual', '', 'Fast reverse proxy'),
    ('ngrok', 'ngrok', 'redteam', 'manual', '', 'Tunnel service client'),
    ('sshuttle', 'sshuttle', 'redteam', 'apt', 'sshuttle', 'VPN over SSH'),
    ('dnscat2', 'dnscat', 'redteam', 'apt', 'dnscat2', 'DNS C2 tunnel'),
    ('iodine', 'iodine', 'redteam', 'apt', 'iodine', 'DNS tunnel'),
    ('pwncat', 'pwncat', 'redteam', 'pipx', 'pwncat-cs', 'Post-exploitation shell'),
    ('penelope', 'penelope', 'redteam', 'pipx', 'penelope-shell-handler', 'Shell handler'),
    ('hoaxshell', 'hoaxshell', 'redteam', 'manual', '', 'Reverse shell generator (lab)'),
    ('villain', 'villain', 'redteam', 'manual', '', 'C2 shell handler (lab)'),
    ('donut', 'donut', 'redteam', 'manual', '', 'Shellcode generator (lab)'),
    ('veil', 'veil', 'redteam', 'apt', 'veil', 'Payload evasion (lab)'),
    ('shellter', 'shellter', 'redteam', 'apt', 'shellter', 'PE infector (lab)'),
    ('unicorn', 'unicorn', 'redteam', 'apt', 'unicorn', 'PowerShell attack vector (lab)'),
    ('powersploit', 'powersploit', 'postexploit', 'apt', 'powersploit', 'PowerShell post-exploit'),
    ('nishang', 'nishang', 'postexploit', 'apt', 'nishang', 'PowerShell offensive scripts'),
    ('laudanum', 'laudanum', 'postexploit', 'apt', 'laudanum', 'Web shells collection'),
    ('webacoo', 'webacoo', 'postexploit', 'apt', 'webacoo', 'Web backdoor cookie'),
    ('dbd', 'dbd', 'postexploit', 'apt', 'dbd', 'Netcat clone encrypted'),
    ('dns2tcp', 'dns2tcp', 'postexploit', 'apt', 'dns2tcp', 'DNS tunnel'),
    ('miredo', 'miredo', 'postexploit', 'apt', 'miredo', 'Teredo tunnel'),
    ('proxytunnel', 'proxytunnel', 'postexploit', 'apt', 'proxytunnel', 'Proxy tunnel'),
    ('ptunnel', 'ptunnel', 'postexploit', 'apt', 'ptunnel', 'ICMP tunnel'),
    ('pwnat', 'pwnat', 'postexploit', 'apt', 'pwnat', 'NAT traversal'),
    ('sslh', 'sslh', 'postexploit', 'apt', 'sslh', 'Protocol multiplexer'),
    ('stunnel', 'stunnel4', 'postexploit', 'apt', 'stunnel4', 'TLS tunnel'),
    ('cryptcat', 'cryptcat', 'postexploit', 'apt', 'cryptcat', 'Encrypted netcat'),
    ('wireshark', 'wireshark', 'sniffing', 'apt', 'wireshark', 'Packet analyzer GUI'),
    ('ettercap', 'ettercap', 'sniffing', 'apt', 'ettercap', 'MITM suite'),
    ('dsniff', 'dsniff', 'sniffing', 'apt', 'dsniff', 'Sniffing tools'),
    ('driftnet', 'driftnet', 'sniffing', 'apt', 'driftnet', 'Image capture sniffing'),
    ('ferret-sidejack', 'ferret-sidejack', 'sniffing', 'apt', 'ferret-sidejack', 'Session hijack'),
    ('hamster-sidejack', 'hamster-sidejack', 'sniffing', 'apt', 'hamster-sidejack', 'Session sidejack'),
    ('hexinject', 'hexinject', 'sniffing', 'apt', 'hexinject', 'Packet injector'),
    ('mitm6', 'mitm6', 'sniffing', 'pipx', 'mitm6', 'IPv6 MITM (lab)'),
    ('netsniff-ng', 'netsniff-ng', 'sniffing', 'apt', 'netsniff-ng', 'Packet sniffing'),
    ('scapy', 'scapy', 'sniffing', 'pipx', 'scapy', 'Packet manipulation'),
    ('sniffjoke', 'sniffjoke', 'sniffing', 'apt', 'sniffjoke', 'IDS evasion'),
    ('sslsplit', 'sslsplit', 'sniffing', 'apt', 'sslsplit', 'SSL MITM'),
    ('tcpreplay', 'tcpreplay', 'sniffing', 'apt', 'tcpreplay', 'Packet replay'),
    ('yersinia', 'yersinia', 'sniffing', 'apt', 'yersinia', 'Layer2 attacks (lab)'),
    ('macchanger', 'macchanger', 'sniffing', 'apt', 'macchanger', 'MAC changer'),
    ('ncrack', 'ncrack', 'auth', 'apt', 'ncrack', 'Network auth cracker'),
    ('chntpw', 'chntpw', 'auth', 'apt', 'chntpw', 'Windows password reset'),
    ('creddump', 'creddump', 'auth', 'apt', 'creddump', 'Credential dump'),
    ('maskprocessor', 'maskprocessor', 'auth', 'apt', 'maskprocessor', 'Mask generator'),
    ('pack', 'pack', 'auth', 'apt', 'pack', 'Password analysis kit'),
    ('pdfcrack', 'pdfcrack', 'auth', 'apt', 'pdfcrack', 'PDF cracker'),
    ('rainbowcrack', 'rcrack', 'auth', 'apt', 'rainbowcrack', 'Rainbow tables'),
    ('rsmangler', 'rsmangler', 'auth', 'apt', 'rsmangler', 'Wordlist mangler'),
    ('samdump2', 'samdump2', 'auth', 'apt', 'samdump2', 'SAM dump'),
    ('seclists', 'seclists', 'auth', 'apt', 'seclists', 'Security wordlists'),
    ('wordlists', 'wordlists', 'auth', 'apt', 'wordlists', 'Kali wordlists'),
    ('brutespray', 'brutespray', 'auth', 'apt', 'brutespray', 'Service bruteforce spray'),
    ('crowbar', 'crowbar', 'auth', 'apt', 'crowbar', 'Bruteforce tool'),
    ('legba', 'legba', 'auth', 'apt', 'legba', 'Credential bruteforcer'),
    ('chkrootkit', 'chkrootkit', 'ctf', 'apt', 'chkrootkit', 'Rootkit checker'),
    ('hashdeep', 'hashdeep', 'ctf', 'apt', 'hashdeep', 'Hashing tools'),
    ('pdf-parser', 'pdf-parser', 'ctf', 'apt', 'pdf-parser', 'PDF analysis'),
    ('pdfid', 'pdfid', 'ctf', 'apt', 'pdfid', 'PDF identifier'),
    ('peepdf', 'peepdf', 'ctf', 'apt', 'peepdf', 'PDF analysis'),
    ('regripper', 'regripper', 'ctf', 'apt', 'regripper', 'Registry ripper'),
    ('rifiuti', 'rifiuti', 'ctf', 'apt', 'rifiuti', 'Recycle bin analysis'),
    ('safecopy', 'safecopy', 'ctf', 'apt', 'safecopy', 'Data recovery copy'),
    ('scrounge-ntfs', 'scrounge-ntfs', 'ctf', 'apt', 'scrounge-ntfs', 'NTFS recovery'),
    ('tcpflow', 'tcpflow', 'ctf', 'apt', 'tcpflow', 'TCP stream capture'),
    ('xplico', 'xplico', 'ctf', 'apt', 'xplico', 'Network forensics'),
    ('yara', 'yara', 'ctf', 'apt', 'yara', 'Malware pattern matching'),
    ('guymager', 'guymager', 'ctf', 'apt', 'guymager', 'Forensic imager'),
    ('dcfldd', 'dcfldd', 'ctf', 'apt', 'dcfldd', 'Forensic dd'),
    ('ddrescue', 'ddrescue', 'ctf', 'apt', 'gddrescue', 'Data recovery'),
    ('extundelete', 'extundelete', 'ctf', 'apt', 'extundelete', 'Ext undelete'),
    ('magicrescue', 'magicrescue', 'ctf', 'apt', 'magicrescue', 'File recovery'),
    ('recoverjpeg', 'recoverjpeg', 'ctf', 'apt', 'recoverjpeg', 'JPEG recovery'),
    ('metagoofil', 'metagoofil', 'ctf', 'apt', 'metagoofil', 'Metadata extraction'),
    ('dradis', 'dradis', 'reporting', 'apt', 'dradis', 'Reporting framework'),
    ('magictree', 'magictree', 'reporting', 'apt', 'magictree', 'Pentest reporting'),
    ('pipal', 'pipal', 'reporting', 'apt', 'pipal', 'Password analysis report'),
    ('cherrytree', 'cherrytree', 'reporting', 'apt', 'cherrytree', 'Notes manager'),
    ('cutycapt', 'cutycapt', 'reporting', 'apt', 'cutycapt', 'Web screenshot'),
    ('keepnote', 'keepnote', 'reporting', 'apt', 'keepnote', 'Notes'),
    ('pandoc', 'pandoc', 'reporting', 'apt', 'pandoc', 'Document converter'),
    ('recordmydesktop', 'recordmydesktop', 'reporting', 'apt', 'recordmydesktop', 'Screen recorder'),
    # EvilGPT skills missing tools (added, nothing removed)
    ("cdncheck","cdncheck","web","go","github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest","CDN/WAF/cloud provider detection"),
    ("subzy","subzy","osint","go","github.com/PentestPad/subzy@latest","Subdomain takeover checker"),
    ("sublist3r","sublist3r","osint","pipx","sublist3r","Subdomain enumeration"),
    ("webanalyze","webanalyze","web","go","github.com/rverton/webanalyze/cmd/webanalyze@latest","Technology fingerprinting (Wappalyzer)"),
    ("gospider","gospider","web","go","github.com/jaeles-project/gospider@latest","Fast web spider"),
    ("eyewitness","eyewitness","web","apt","eyewitness","Website screenshot recon"),
    ("webscreenshot","webscreenshot","web","pipx","webscreenshot","Website screenshots"),
    ("graphql-cop","graphql-cop","web","manual","git clone https://github.com/dolevf/graphql-cop ~/tools/graphql-cop + wrapper ~/.local/bin/graphql-cop","GraphQL security audit"),
    ("nslookup","nslookup","network","apt","dnsutils","DNS lookup"),
    ("clairvoyance","clairvoyance","web","pipx","git+https://github.com/nikitastupin/clairvoyance.git","GraphQL schema extraction"),
    ("trufflehog","trufflehog","osint","manual","GitHub release tar.gz se ~/.local/bin (go install replace directives ki wajah se fail)","Secret scanning"),
    ("gitleaks","gitleaks","osint","go","github.com/zricethezav/gitleaks/v8@latest","Git secret scanning"),
    ("git-dumper","git-dumper","web","pipx","git-dumper","Exposed .git dumper"),
]

REGISTRY = {name: {"name": name, "binary": binary, "category": cat,
                   "install_method": method, "install_package": pkg, "desc": desc}
            for name, binary, cat, method, pkg, desc in _TOOLS}


USER_BIN_DIRS = [os.path.expanduser("~/go/bin"),
                 os.path.expanduser("~/.local/bin"),
                 os.path.expanduser("~/.npm-global/bin")]

# System binary jo naam same hai lekin tool doosra hai (Python httpx CLI
# ProjectDiscovery httpx nahi hai, -silent/-json flags nahi samajhta).
WRONG_SYSTEM_BINARY = {"httpx"}


def find_binary(name: str):
    entry = REGISTRY.get(name)
    binary = entry["binary"] if entry else name
    for d in USER_BIN_DIRS:
        cand = os.path.join(d, binary)
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    found = shutil.which(binary)
    if name in WRONG_SYSTEM_BINARY and found in ("/usr/bin/" + binary,
                                                  "/bin/" + binary):
        return None  # ghalat binary installed nahi mana jayega, auto-install hoga
    return found


def is_installed(name: str) -> bool:
    return find_binary(name) is not None


def installed_count() -> int:
    return sum(1 for n in REGISTRY if is_installed(n))


# apt walay tools ke user-level alternative (sudo na ho to pehle ye try hote hain)
USER_ALTERNATIVES = {
    "sqlmap": ("pipx", "sqlmap"),
    "wpscan": ("gem", "wpscan"),
    "nikto": ("manual", "git clone https://github.com/sullo/nikto ~/tools/nikto"),
    "dirb": ("manual", "gobuster/feroxbuster/dirsearch use karo (user-level mil jate hain)"),
    "theharvester": ("pipx", "theHarvester"),
    "enum4linux-ng": ("pipx", "enum4linux-ng"),
    "smbmap": ("pipx", "smbmap"),
    "autorecon": ("pipx", "autorecon"),
    "testssl": ("manual", "git clone https://github.com/drwetter/testssl.sh ~/tools/testssl.sh"),
    "jwt-tool": ("pipx", "jwt-tool"),
    "arjun": ("pipx", "arjun"),
    "paramspider": ("pipx", "paramspider"),
}


def _install_cmd(entry):
    method, pkg = entry["install_method"], entry["install_package"]
    if method == "apt":
        # User-level alternative pehle; apt sirf jab sudo passwordless ho.
        alt = USER_ALTERNATIVES.get(entry["name"])
        try:
            import privileges as _priv
            sudo_ok = _priv.sudo_passwordless()
        except Exception:
            sudo_ok = False
        if alt and alt[0] in ("pipx", "gem"):
            method, pkg = alt
        elif not sudo_ok:
            return None  # apt sudo password mangega; manual command report hoga
    if method == "go":
        return ["go", "install", pkg]
    if method == "pipx":
        return ["pipx", "install", pkg]
    if method == "gem":
        return ["gem", "install", "--user-install", pkg]
    if method == "npm":
        return ["npm", "install", "-g", "--prefix", os.path.expanduser("~/.npm-global"), pkg]
    if method == "apt":
        return ["sudo", "-n", "apt-get", "install", "-y", pkg]
    return None


async def install_tool(name: str, timeout: int = None) -> dict:
    """Install a missing tool on demand. Never refuses the whole task:
    returns a clear blocker + manual command if auto-install cannot finish."""
    entry = REGISTRY.get(name)
    if not entry:
        return {"ok": False, "tool": name, "error": f"unknown tool '{name}' (not in registry)"}
    if is_installed(name):
        return {"ok": True, "tool": name, "already_installed": True, "path": find_binary(name)}
    cmd = _install_cmd(entry)
    if cmd is None and entry["install_method"] != "github":
        if entry["install_method"] == "apt":
            alt = USER_ALTERNATIVES.get(name)
            return {"ok": False, "tool": name,
                    "error": "apt install ke liye sudo password chahiye (passwordless nahi hai); "
                             "BugStrike password nahi mangta/store karta",
                    "manual_command": f"sudo apt install -y {entry['install_package']}",
                    "user_alternative": alt[1] if alt else None,
                    "next": "Manual command chalao ya alternative tool use karo; baaki kaam jaari hai."}
        return {"ok": False, "tool": name,
                "error": "no automatic install recipe; install manually then retry",
                "manual_hint": f"search Kali/apt/go/pipx for {entry['binary']}"}
    if entry["install_method"] == "github":
        # GitHub release zip se user-level binary (~/.local/bin), sudo nahi.
        import tempfile, urllib.request, zipfile
        try:
            dest_dir = os.path.expanduser("~/.local/bin")
            os.makedirs(dest_dir, exist_ok=True)
            with tempfile.TemporaryDirectory() as td:
                zpath = os.path.join(td, "tool.zip")
                urllib.request.urlretrieve(entry["install_package"], zpath)
                with zipfile.ZipFile(zpath) as z:
                    z.extractall(td)
                src = os.path.join(td, entry["binary"])
                dest = os.path.join(dest_dir, entry["binary"])
                shutil.copyfile(src, dest)
                os.chmod(dest, 0o755)
        except Exception as e:
            return {"ok": False, "tool": name,
                    "error": f"github release install fail: {e}",
                    "manual_command": f"curl -L -o /tmp/{name}.zip {entry['install_package']} && unzip -o /tmp/{name}.zip -d ~/.local/bin && chmod +x ~/.local/bin/{entry['binary']}",
                    "next": "Alternative subfinder/assetfinder/amass use karo; baaki kaam jaari hai."}
        return {"ok": is_installed(name), "tool": name,
                "installed": is_installed(name), "path": find_binary(name)}
    timeout = timeout or config.INSTALL_TIMEOUT
    env = dict(os.environ)
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, env=env)
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        text = out.decode(errors="replace")[-2000:]
    except asyncio.TimeoutError:
        return {"ok": False, "tool": name, "error": f"install timed out after {timeout}s",
                "command": " ".join(cmd)}
    except FileNotFoundError as e:
        return {"ok": False, "tool": name, "error": f"installer missing: {e}",
                "command": " ".join(cmd)}
    if is_installed(name):
        return {"ok": True, "tool": name, "installed": True, "path": find_binary(name)}
    hint = " ".join(cmd)
    if entry["install_method"] == "apt":
        hint = f"sudo apt install -y {entry['install_package']}"
    return {"ok": False, "tool": name, "error": "auto-install did not finish",
            "manual_command": hint, "output_tail": text}


# Huzaifa ke apne desktop tools (FlareTracer, BACScan) registry mein
try:
    import custom_tools as _custom_tools
    _custom_tools.register(__import__(__name__))
except Exception:
    pass
