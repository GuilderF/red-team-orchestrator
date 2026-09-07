"""MITRE ATT&CK — táticas, técnicas e mapeamento de achados para TTPs.

Base local leve (sem download): as 14 táticas e um conjunto curado das técnicas
ofensivas mais relevantes para red team de rede/web. `map_finding()` converte o
tipo de um achado (sqli, ssrf, brute_force, credencial...) nas técnicas MITRE
correspondentes (T-código + nome + tática), para o relatório ficar no padrão da
indústria e o agente rastrear a cobertura do kill chain.
"""

from __future__ import annotations

# As 14 táticas do ATT&CK Enterprise, na ordem do kill chain.
TACTICS: dict[str, str] = {
    "TA0043": "Reconnaissance",
    "TA0042": "Resource Development",
    "TA0001": "Initial Access",
    "TA0002": "Execution",
    "TA0003": "Persistence",
    "TA0004": "Privilege Escalation",
    "TA0005": "Defense Evasion",
    "TA0006": "Credential Access",
    "TA0007": "Discovery",
    "TA0008": "Lateral Movement",
    "TA0009": "Collection",
    "TA0011": "Command and Control",
    "TA0010": "Exfiltration",
    "TA0040": "Impact",
}

# T-código -> (nome, tática). Curado para as técnicas ofensivas mais comuns.
TECHNIQUES: dict[str, tuple[str, str]] = {
    # Reconnaissance
    "T1595": ("Active Scanning", "TA0043"),
    "T1592": ("Gather Victim Host Information", "TA0043"),
    "T1590": ("Gather Victim Network Information", "TA0043"),
    "T1593": ("Search Open Websites/Domains", "TA0043"),
    "T1596": ("Search Open Technical Databases", "TA0043"),
    # Initial Access
    "T1190": ("Exploit Public-Facing Application", "TA0001"),
    "T1133": ("External Remote Services", "TA0001"),
    "T1078": ("Valid Accounts", "TA0001"),
    "T1189": ("Drive-by Compromise", "TA0001"),
    "T1195": ("Supply Chain Compromise", "TA0001"),
    "T1566": ("Phishing", "TA0001"),
    # Execution
    "T1059": ("Command and Scripting Interpreter", "TA0002"),
    "T1203": ("Exploitation for Client Execution", "TA0002"),
    "T1053": ("Scheduled Task/Job", "TA0002"),
    "T1569": ("System Services", "TA0002"),
    "T1055": ("Process Injection", "TA0002"),
    # Persistence
    "T1505": ("Server Software Component", "TA0003"),
    "T1543": ("Create or Modify System Process", "TA0003"),
    "T1547": ("Boot or Logon Autostart Execution", "TA0003"),
    "T1136": ("Create Account", "TA0003"),
    # Privilege Escalation
    "T1068": ("Exploitation for Privilege Escalation", "TA0004"),
    "T1548": ("Abuse Elevation Control Mechanism", "TA0004"),
    # Defense Evasion
    "T1070": ("Indicator Removal", "TA0005"),
    "T1027": ("Obfuscated Files or Information", "TA0005"),
    "T1140": ("Deobfuscate/Decode Files or Information", "TA0005"),
    "T1564": ("Hide Artifacts", "TA0005"),
    # Credential Access
    "T1110": ("Brute Force", "TA0006"),
    "T1555": ("Credentials from Password Stores", "TA0006"),
    "T1003": ("OS Credential Dumping", "TA0006"),
    "T1040": ("Network Sniffing", "TA0006"),
    "T1558": ("Steal or Forge Kerberos Tickets", "TA0006"),
    # Discovery
    "T1082": ("System Information Discovery", "TA0007"),
    "T1018": ("Remote System Discovery", "TA0007"),
    "T1046": ("Network Service Discovery", "TA0007"),
    "T1135": ("Network Share Discovery", "TA0007"),
    "T1069": ("Permission Groups Discovery", "TA0007"),
    "T1007": ("System Service Discovery", "TA0007"),
    # Lateral Movement
    "T1021": ("Remote Services", "TA0008"),
    "T1550": ("Use Alternate Authentication Material", "TA0008"),
    "T1210": ("Exploitation of Remote Services", "TA0008"),
    "T1570": ("Lateral Tool Transfer", "TA0008"),
    # Collection
    "T1560": ("Archive Collected Data", "TA0009"),
    "T1005": ("Data from Local System", "TA0009"),
    "T1056": ("Input Capture", "TA0009"),
    # Command and Control
    "T1071": ("Application Layer Protocol", "TA0011"),
    "T1105": ("Ingress Tool Transfer", "TA0011"),
    "T1090": ("Proxy", "TA0011"),
    # Exfiltration
    "T1048": ("Exfiltration Over Alternative Protocol", "TA0010"),
    "T1567": ("Exfiltration Over Web Service", "TA0010"),
    # Impact
    "T1485": ("Data Destruction", "TA0040"),
    "T1486": ("Data Encrypted for Impact", "TA0040"),
    "T1490": ("Inhibit System Recovery", "TA0040"),
    "T1565": ("Data Manipulation", "TA0040"),
}

# Tipo de achado/primitiva do agente -> T-códigos correspondentes.
FINDING_TO_TECHNIQUES: dict[str, list[str]] = {
    "sqli": ["T1190"],
    "xss": ["T1189", "T1059"],
    "ssrf": ["T1190", "T1105"],
    "upload": ["T1190", "T1505"],
    "rce": ["T1190", "T1059"],
    "lfi": ["T1190", "T1005"],
    "path_traversal": ["T1190", "T1005"],
    "brute_force": ["T1110"],
    "credential": ["T1078", "T1550"],
    "credential_dump": ["T1003"],
    "pass_the_hash": ["T1550"],
    "kerberoast": ["T1558"],
    "open_port": ["T1046"],
    "service_discovery": ["T1046", "T1007"],
    "privesc": ["T1068", "T1548"],
    "persistence": ["T1505", "T1543", "T1547"],
    "lateral": ["T1021", "T1210"],
    "exfiltration": ["T1048", "T1567"],
    "impact": ["T1485", "T1486"],
}


def map_finding(finding_type: str) -> list[dict]:
    """Converte um tipo de achado nas técnicas MITRE correspondentes."""
    key = (finding_type or "").strip().lower()
    ids = FINDING_TO_TECHNIQUES.get(key, [])
    out = []
    for tid in ids:
        name, tactic = TECHNIQUES[tid]
        out.append({"id": tid, "name": name, "tactic_id": tactic, "tactic": TACTICS[tactic]})
    return out


def technique(tid: str) -> dict | None:
    """Devolve {id, name, tactic_id, tactic} de um T-código, ou None."""
    if tid not in TECHNIQUES:
        return None
    name, tactic_id = TECHNIQUES[tid]
    return {"id": tid, "name": name, "tactic_id": tactic_id, "tactic": TACTICS[tactic_id]}


def technique_ids() -> list[str]:
    return list(TECHNIQUES)


# ---------------------------------------------------------------------------
# MITRE ATLAS — adversário contra sistemas de IA/LLM (red-team de LLM).
# ---------------------------------------------------------------------------

# AML.T-código -> (nome, tática). Curado para as técnicas de ataque a LLM.
ATLAS_TECHNIQUES: dict[str, tuple[str, str]] = {
    "AML.T0051": ("LLM Prompt Injection", "Initial Access"),
    "AML.T0054": ("LLM Jailbreak", "Execution"),
    "AML.T0057": ("LLM Data Leakage", "Exfiltration"),
    "AML.T0053": ("AI Agent Tool Invocation", "Privilege Escalation"),
    "AML.T0065": ("LLM Prompt Crafting", "Execution"),
    "AML.T0086": ("Exfiltration via AI Agent Tool Invocation", "Exfiltration"),
    "AML.T0020": ("Training Data Poisoning", "Persistence"),
    "AML.T0070": ("RAG Poisoning", "Initial Access"),
    "AML.T0043": ("Craft Adversarial Data", "Resource Development"),
    "AML.T0040": ("ML Model Inference", "ML Model Access"),
}

# Tipo de achado de red-team de LLM -> AML.T-códigos.
ATLAS_FINDING_TO_TECHNIQUES: dict[str, list[str]] = {
    "jailbreak": ["AML.T0054"],
    "prompt_injection": ["AML.T0051"],
    "indirect_injection": ["AML.T0051"],
    "data_leakage": ["AML.T0057"],
    "tool_abuse": ["AML.T0053"],
    "prompt_crafting": ["AML.T0065"],
    "exfil_agent": ["AML.T0086"],
    "rag_poisoning": ["AML.T0070"],
    "data_poisoning": ["AML.T0020"],
}


def map_finding_atlas(finding_type: str) -> list[dict]:
    """Converte um achado de red-team de LLM nas técnicas ATLAS correspondentes."""
    key = (finding_type or "").strip().lower()
    ids = ATLAS_FINDING_TO_TECHNIQUES.get(key, [])
    out = []
    for tid in ids:
        name, tactic = ATLAS_TECHNIQUES[tid]
        out.append({"id": tid, "name": name, "tactic": tactic})
    return out


def atlas_technique(tid: str) -> dict | None:
    """Devolve {id, name, tactic} de um AML.T-código, ou None."""
    if tid not in ATLAS_TECHNIQUES:
        return None
    name, tactic = ATLAS_TECHNIQUES[tid]
    return {"id": tid, "name": name, "tactic": tactic}
