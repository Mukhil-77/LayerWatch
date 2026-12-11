"""Small ATT&CK lookup for the techniques LayerWatch emits."""
TECH = {
 "T1046": ("Network Service Discovery", "Discovery"),
 "T1110": ("Brute Force", "Credential Access"),
 "T1498": ("Network Denial of Service", "Impact"),
 "T1498.002": ("Reflection Amplification", "Impact"),
 "T1071": ("Application Layer Protocol", "Command and Control"),
 "T1071.004": ("DNS", "Command and Control"),
 "T1048": ("Exfiltration Over Alternative Protocol", "Exfiltration"),
 "T1557.002": ("ARP Cache Poisoning", "Collection"),
 "T1040": ("Network Sniffing", "Credential Access"),
 "T1190": ("Exploit Public-Facing Application", "Initial Access"),
 "T1595": ("Active Scanning", "Reconnaissance"),
 "T1573": ("Encrypted Channel", "Command and Control"),
 "T1021": ("Remote Services", "Lateral Movement"),
 "T1059": ("Command and Scripting Interpreter", "Execution"),
 "T1003": ("OS Credential Dumping", "Credential Access"),
 "T1499": ("Endpoint Denial of Service", "Impact"),
 "T1568": ("Dynamic Resolution", "Command and Control"),
}
def label(t: str) -> str:
    n, tac = TECH.get(t, ("", ""))
    return f"{t} {tac}".strip() if tac else t
def tactic(t: str) -> str:
    return TECH.get(t, ("", "Unknown"))[1]
