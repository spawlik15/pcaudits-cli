from pathlib import Path
import re
import json
import csv
import argparse
from typing import Dict, List, Optional
import sys

try:
    from rich import print as rprint
    from rich.table import Table
except Exception:
    def rprint(*a, **k): print(*a, **k)
    Table = None

try:
    import questionary
    HAS_QUESTIONARY = True
except Exception:
    HAS_QUESTIONARY = False

DEFAULT_FIELDS = [
    "HostName",
    "Domain",
    "UserName",
    "OSName",
    "OSVersion",
    "SerialNumber",
    "Manufacturer",
    "Model",
    "CPU",
    "RAM",
    "Disk",
    "MAC",
    "IP"
]

DEFAULT_REGEX = {
    "HostName": r"(?:Host\s*name|Local account)[:=]\s*([^\s\\]+)(?:\\.*)?$",
    "Domain": r"(?:User name|Local account)[:=]\s*([^\\]+)\\.*$",
    "UserName": r"(?:User name|Local account)[:=]\s*.+\\(.+)$",
    "OSName": r"^\s*Name[:=]\s*(.+)$",
    "OSVersion": r"^\s*Version[:=]\s*(.+)$",
    "SerialNumber": r"Serial\s*number[:=]\s*(\S+)",
    "Manufacturer": r"Manufacturer[:=]\s*(.+)$",
    "Model": r"Model[:=]\s*(.+)$",
    "CPU": r"Processor[:=]\s*(.+)$",
    "RAM": r"Capacity:\s*(.+)$",
    "Disk": r"Disk[:=]\s*(.+?)\s*\(",
    "IP": r"IP[-\s]*address[:=]\s*([\d\.]+)",
    "MAC": r"Adapter\s*MAC[-\s]*address[:=]\s*([0-9A-Fa-f:]{17})"
}

COMMON_KEY_ALIASES = {
    "hostname": ["computer name", "hostname", "host name", "name", "local account"],
    "domain": ["user name", "local account"],
    "username": ["user name", "local account"],
    "osname": ["os name"],
    "osversion": ["os version", "version"],
    "serialnumber": ["serial", "serial number", "sn"],
    "manufacturer": ["vendor", "maker"],
    "model": ["product", "model"],
    "cpu": ["processor", "cpu"],
    "ram": ["memory", "ram", "physical memory"],
    "disk": ["hdd", "disk", "disk size", "storage"],
    "mac": ["mac address", "mac"],
    "ip": ["ipv4", "ip address", "ip", "ip-address"]
}

def normalize_key(k: str) -> str:
    return re.sub(r'[^a-z0-9]', '', k.lower())

def build_alias_map():
    m = {}
    for canonical, aliases in COMMON_KEY_ALIASES.items():
        names = [canonical] + aliases
        m[canonical] = [normalize_key(n) for n in names]
    return m

ALIAS_MAP = build_alias_map()
KV_PATTERN = re.compile(r'^\s*([^:=]+?)\s*(?:[:=])\s*(.+?)\s*$')

def parse_kv_lines(text: str) -> Dict[str, str]:
    out = {}
    for line in text.splitlines():
        m = KV_PATTERN.match(line)
        if m:
            key = m.group(1).strip()
            val = m.group(2).strip()
            if key not in out:
                out[key] = val
    return out

def map_keys_to_fields(kv: Dict[str, str], requested_fields: List[str]) -> Dict[str, Optional[str]]:
    norm_map = {normalize_key(k): v for k, v in kv.items()}
    result = {}
    for field in requested_fields:
        found = None
        nf = normalize_key(field)
        for canon, alias_list in ALIAS_MAP.items():
            if nf == canon:
                for a in alias_list:
                    if a in norm_map:
                        found = norm_map[a]
                        break
                if found:
                    break
        if not found and nf in norm_map:
            found = norm_map[nf]
        result[field] = found
    return result

def extract_mac_for_private_ip(text: str) -> Optional[str]:
    mac_pattern = re.compile(r'(?:MAC|Adapter MAC)[-\s]*address[:=]?\s*([0-9A-Fa-f:]{17})')
    ip_pattern = re.compile(r'(?:IP|Adapter IP)[-\s]*address[:=]?\s*([\d\.]+)')
    macs = mac_pattern.findall(text)
    ips = ip_pattern.findall(text)
    lines = text.splitlines()
    for i, line in enumerate(lines):
        ipm = ip_pattern.search(line)
        if ipm and ipm.group(1).startswith(("192.168.", "10.", "172.16.")):
            for j in range(max(0, i-5), min(len(lines), i+6)):
                mm = mac_pattern.search(lines[j])
                if mm:
                    return mm.group(1)
    if macs:
        return macs[0]
    return None

def extract_private_ip(text: str) -> Optional[str]:
    ip_pattern = re.compile(r'(?:IP|Adapter IP)[-\s]*address[:=]?\s*([\d\.]+)')
    lines = text.splitlines()
    for i, line in enumerate(lines):
        m = ip_pattern.search(line)
        if m and m.group(1).startswith(("192.168.", "10.", "172.16.")):
            return m.group(1)
    m = ip_pattern.search(text)
    if m:
        return m.group(1)
    return None

def apply_regex_config(text: str, regex_config: Dict[str, str]) -> Dict[str, Optional[str]]:
    out = {}
    for field, pattern in regex_config.items():
        try:
            r = re.compile(pattern, re.IGNORECASE | re.MULTILINE)
            m = r.search(text)
            if m:
                if m.groups():
                    out[field] = m.group(1).strip()
                else:
                    out[field] = m.group(0).strip()
            else:
                out[field] = None
        except re.error as e:
            out[field] = f"__REGEX_ERROR__:{e}"
    return out

def process_single_file(path: Path, fields: List[str], regex_config: Optional[Dict[str, str]]) -> Dict[str, Optional[str]]:
    text = path.read_text(encoding="utf-8", errors="ignore")
    result = {f: None for f in fields}
    if regex_config:
        res_regex = apply_regex_config(text, regex_config)
        for f in fields:
            if res_regex.get(f) is not None:
                result[f] = res_regex[f]
    missing = [f for f, v in result.items() if v is None]
    if missing:
        kv = parse_kv_lines(text)
        mapped = map_keys_to_fields(kv, missing)
        for f in missing:
            if mapped.get(f) is not None:
                result[f] = mapped[f]
    if "MAC" in fields and result["MAC"] is None:
        mac_val = extract_mac_for_private_ip(text)
        if mac_val:
            result["MAC"] = mac_val
    if "IP" in fields and result["IP"] is None:
        ip_val = extract_private_ip(text)
        if ip_val:
            result["IP"] = ip_val
    return result

def find_text_files(input_path: Path) -> List[Path]:
    if input_path.is_file():
        return [input_path]
    files = []
    for p in input_path.rglob("*.txt"):
        files.append(p)
    if not files and input_path.is_dir():
        for p in input_path.iterdir():
            if p.is_file():
                files.append(p)
    return sorted(files)

def write_output(rows: List[Dict[str, Optional[str]]], fields: List[str], out_path: Optional[Path], fmt: str):
    if fmt == "json":
        data = {"fields": fields, "rows": rows}
        s = json.dumps(data, indent=2, ensure_ascii=False)
        if out_path:
            out_path.write_text(s, encoding="utf-8")
            rprint(f"[+] Zapisano JSON do: {out_path}")
        else:
            print(s)
    else:
        if out_path:
            f = open(out_path, "w", newline="", encoding="utf-8")
        else:
            f = sys.stdout
        writer = csv.DictWriter(f, fieldnames=["source"] + fields, delimiter=';')
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
        if out_path:
            f.close()
            rprint(f"[+] Zapisano CSV do: {out_path}")

def load_regex_config(path: Optional[Path]) -> Optional[Dict[str, str]]:
    if not path:
        return None
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(obj, dict):
            return {str(k): str(v) for k, v in obj.items()}
        else:
            rprint("[!] Plik konfiguracyjny powinien zawierać JSON object mapping field->regex")
            return None
    except Exception as e:
        rprint(f"[!] Nie udało się wczytać configu regex: {e}")
        return None

def parse_args():
    p = argparse.ArgumentParser(prog="freepcaudit-cli",
                                description="Parser raportów tekstowych (FreePCAudit) -> CSV/JSON")
    p.add_argument("input", help="Plik tekstowy lub katalog z plikami .txt", type=Path)
    p.add_argument("-f", "--fields", help="Pola do wyciągnięcia, przecinek oddziela (domyślnie predefiniowane).",
                   default=",".join(DEFAULT_FIELDS))
    p.add_argument("-c", "--config", help="JSON file z mapowaniem field->regex", type=Path, default=None)
    p.add_argument("-o", "--out", help="Plik wyjściowy (.csv lub .json). Jeśli brak - wypisuje na stdout.", type=Path,
                   default=None)
    p.add_argument("-F", "--format", choices=["csv", "json"], default="csv", help="Format wyjścia")
    p.add_argument("--interactive", action="store_true", help="Interaktywny wybór pól (wymaga questionary).")
    p.add_argument("--sample-config", action="store_true", help="Wyświetl przykładowy config JSON i zakończ.")
    return p.parse_args()

SAMPLE_CONFIG = {
    "HostName": r"(?:Host\s*name|Local account)[:=]\s*([^\s\\]+)(?:\\.*)?$",
    "OSName": r"^\s*Name[:=]\s*(.+)$",
    "OSVersion": r"^\s*Version[:=]\s*(.+)$",
    "SerialNumber": r"(?:Serial(?:\s*Number)?|SN)[:=]?\s*([A-Z0-9\-]+)",
    "IP": r"(?:IP(?:\s*Address)?|IPv4)[:=]?\s*([\d\.]+)"
}

def main():
    args = parse_args()
    if args.sample_config:
        print(json.dumps(SAMPLE_CONFIG, indent=2, ensure_ascii=False))
        return
    if args.interactive and not HAS_QUESTIONARY:
        rprint("[!] Interaktywny tryb wymaga zainstalowanego `questionary`. Wypada kontynuować bez interfejsu.")
        args.interactive = False
    input_path: Path = args.input
    if not input_path.exists():
        rprint(f"[!] Nie znaleziono ścieżki: {input_path}")
        return
    fields = [s.strip() for s in args.fields.split(",") if s.strip()]
    if args.interactive:
        choices = fields.copy()
        q = questionary.checkbox("Wybierz pola do wyciągnięcia:", choices=choices, validate=lambda a: len(a)>0)
        sel = q.ask()
        if sel:
            fields = sel
    regex_conf = load_regex_config(args.config)
    if regex_conf is None:
        regex_conf = DEFAULT_REGEX
    files = find_text_files(input_path)
    if not files:
        rprint("[!] Nie znaleziono plików do przetworzenia.")
        return
    rows = []
    for f in files:
        try:
            parsed = process_single_file(f, fields, regex_conf)
            row = {"source": str(f)}
            for fld in fields:
                row[fld] = parsed.get(fld)
            rows.append(row)
            rprint(f"[ok] Przetworzono: {f}")
        except Exception as e:
            rprint(f"[err] Błąd dla {f}: {e}")
    write_output(rows, fields, args.out, args.format)
    if rows and Table:
        tbl = Table(title="Preview wyników (pierwsze 8 plików)")
        tbl.add_column("source", overflow="fold")
        for fld in fields:
            tbl.add_column(fld, overflow="fold")
        for r in rows[:8]:
            tbl.add_row(*(r.get("source","") , *[str(r.get(f,"")) for f in fields]))
        rprint(tbl)

if __name__ == "__main__":
    main()