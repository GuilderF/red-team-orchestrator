"""Inventário de ferramentas de cybersec disponíveis no Kali.

`list_tools` devolve as ferramentas INSTALADAS (via shutil.which, no momento da
chamada) agrupadas por categoria — para o modelo saber o arsenal completo e
operá-lo via run_command (shell livre). Nada aqui executa nada: é só descoberta
determinística do que está disponível.
"""

from __future__ import annotations

import shutil
from typing import Any

from src.tools.registry import Tool, ToolRegistry

# Arsenal completo de cybersec (categoria -> binários). A tool checa quais estão
# instalados no momento da chamada e devolve SOMENTE os disponíveis.
ARSENAL: list[tuple[str, list[str]]] = [
    ("Recon / enumeração", [
        "nmap", "masscan", "rustscan", "naabu", "unicornscan", "arp-scan",
        "netdiscover", "nbtscan", "dmitry", "theharvester", "amass", "subfinder",
        "assetfinder", "dnsenum", "dnsrecon", "fierce", "dig", "host", "whois",
        "recon-ng", "spiderfoot", "snmpcheck", "onesixtyone", "enum4linux",
        "enum4linux-ng", "smbclient", "smbmap", "ldapsearch", "whatweb", "wafw00f",
    ]),
    ("Web", [
        "gobuster", "dirb", "dirsearch", "ffuf", "wfuzz", "feroxbuster", "nikto",
        "wpscan", "joomscan", "sqlmap", "sqlninja", "skipfish", "davtest", "cadaver",
    ]),
    ("Varredura de vulnerabilidades", [
        "nikto", "nuclei", "wapiti", "lynis", "legion", "searchsploit",
    ]),
    ("Exploração", [
        "msfconsole", "msfvenom", "sqlmap", "beef-xss", "commix", "routersploit",
        "setoolkit", "searchsploit",
    ]),
    ("Senhas / brute-force", [
        "hydra", "john", "hashcat", "hashid", "cewl", "crunch", "medusa", "ncrack",
        "patator",
    ]),
    ("Wireless", [
        "aircrack-ng", "airodump-ng", "airmon-ng", "aireplay-ng", "reaver",
        "pixiewps", "wifite", "kismet", "bettercap", "wifiphisher",
    ]),
    ("Sniffing / spoofing", [
        "wireshark", "tshark", "tcpdump", "ettercap", "bettercap", "macchanger",
        "responder", "mitmproxy", "dsniff", "arpspoof",
    ]),
    ("Pós-exploração / AD", [
        "netexec", "crackmapexec", "evil-winrm", "smbclient", "impacket-secretsdump",
        "impacket-psexec", "impacket-wmiexec", "impacket-smbexec",
        "impacket-GetNPUsers", "impacket-GetUserSPNs", "impacket-GetADUsers",
        "impacket-ntlmrelayx", "mimikatz", "chisel", "ligolo-ng", "socat", "nc",
        "ncat", "proxychains4", "proxychains",
    ]),
    ("Forense / reverse engineering", [
        "binwalk", "foremost", "volatility3", "vol", "autopsy", "ghidra", "radare2",
        "r2", "rizin", "rz-bin", "gdb", "gdb-multiarch", "checksec", "ltrace",
        "strace", "objdump", "readelf", "strings", "exiftool", "jadx", "apktool",
        "afl-fuzz", "angr", "retdec", "cutter", "ropper",
    ]),
    ("OSINT", ["theharvester", "sherlock", "holehe", "maigret", "phoneinfoga"]),
]


def list_tools_tool(args: dict[str, Any]) -> str:
    """Devolve as ferramentas de cybersec INSTALADAS, agrupadas por categoria."""
    category = str(args.get("category", "")).strip().lower() or None
    lines: list[str] = []
    total = 0
    for cat, tools in ARSENAL:
        if category and category not in cat.lower():
            continue
        found = [t for t in tools if shutil.which(t)]
        if not found:
            continue
        total += len(found)
        lines.append(f"{cat} ({len(found)}):")
        lines.append("  " + ", ".join(found))
    if not lines:
        return "(nenhuma ferramenta da lista encontrada)"
    header = f"Arsenal de cybersec instalado — {total} ferramenta(s):"
    if category:
        header = f"Categoria '{category}' — {total} ferramenta(s) instalada(s):"
    return header + "\n" + "\n".join(lines)


def build_inventory_tools(registry: ToolRegistry) -> None:
    registry.register(
        Tool(
            name="list_tools",
            description=(
                "Lista as ferramentas de cybersec INSTALADAS no Kali, agrupadas por "
                "categoria (recon, web, varredura de vuln, exploração, senhas, "
                "wireless, sniffing, pós-exploração/AD, forense, OSINT). Use para "
                "descobrir o arsenal disponível antes de operar uma ferramenta via "
                "run_command (shell livre). Opcional: filtre por 'category' "
                "(ex.: 'senhas', 'web', 'wireless')."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "category": {
                        "type": "string",
                        "description": "Filtro por categoria (ex.: 'web', 'senhas', 'wireless'). Opcional.",
                    },
                },
                "required": [],
            },
            target_arg=None,
            func=list_tools_tool,
        )
    )
