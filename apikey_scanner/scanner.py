"""Secret scanner."""
import re, os
from pathlib import Path
from dataclasses import dataclass
from typing import List

@dataclass
class Finding:
    file: str
    line: int
    type: str
    severity: str
    value: str

PATTERNS = [
    ("OpenAI", r"sk-[A-Za-z0-9]{20,}", "high"),
    ("Anthropic", r"sk-ant-[A-Za-z0-9_-]{20,}", "high"),
    ("AWS", r"AKIA[0-9A-Z]{16}", "high"),
    ("GitHub", r"gh[ps]_[A-Za-z0-9_]{36,}", "high"),
    ("Stripe", r"sk_live_[0-9a-zA-Z]{24,}", "high"),
    ("Google", r"AIza[0-9A-Za-z_-]{35}", "high"),
    ("Discord", r"[MN][A-Za-z\d]{23,}\.[\w-]{6,}\.[\w-]{27,}", "high"),
    ("Slack", r"xoxb-[0-9]{10,}-[0-9a-zA-Z-]{24,}", "high"),
    ("Telegram", r"[0-9]{8,10}:[A-Za-z0-9_-]{35}", "high"),
    ("API Key", r"(?:api[_-]?key|apikey)['"\s:=]+['"]?[A-Za-z0-9_\-]{20,}", "medium"),
    ("Secret", r"(?:secret[_-]?key|client[_-]?secret)['"\s:=]+['"]?[A-Za-z0-9_\-]{20,}", "medium"),
    ("Private Key", r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----", "high"),
]

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
SKIP_EXT = {".pyc", ".exe", ".dll", ".so", ".png", ".jpg", ".gif"}

def mask(s):
    if len(s) <= 8: return "*" * len(s)
    return s[:4] + "*" * (len(s) - 8) + s[-4:]

def scan_file(filepath):
    findings = []
    try:
        lines = Path(filepath).read_text(errors="ignore").split("\n")
        for i, line in enumerate(lines, 1):
            if any(x in line.lower() for x in ["example", "placeholder", "xxx"]): continue
            for name, pattern, sev in PATTERNS:
                for m in re.finditer(pattern, line):
                    findings.append(Finding(str(filepath), i, name, sev, mask(m.group())))
    except: pass
    return findings

def scan_dir(path="."):
    all_f = []
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f in files:
            if Path(f).suffix in SKIP_EXT: continue
            all_f.extend(scan_file(Path(root) / f))
    return all_f
