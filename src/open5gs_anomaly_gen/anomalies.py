import re, random, datetime as dt, string
from typing import Dict, List, Optional

PRINTF_PATTERN = re.compile(r"%(?:\d+\$)?[-+#0 ]?(?:\d+|\*)?(?:\.(?:\d+|\*))?(hh|h|l|ll|z|j|t|L)?[diuoxXfFeEgGaAcspn%]")
TIMESTAMP_RE = re.compile(r"(?P<date>\d{2}/\d{2})\s+(?P<time>\d{2}:\d{2}:\d{2}\.\d{3})")
LEVEL_TAG = re.compile(r"(\[(amf|smf|upf|udm|ausf|pcf|nrf|nssf|scp|bsf)\]\s*)(DEBUG|INFO|WARN|ERROR|FATAL)", re.I)

MANDATORY_KEYWORDS = {
    "amf": ["Registration request", "Security mode", "Authentication", "InitialContextSetup", "PDU Session"],
    "smf": ["PFCP Association", "Session Establishment", "N4 Session", "PDU Session", "Create Session"],
    "upf": ["PFCP", "Association", "Session", " FAR ", "PDR ", "QER "],
    "nrf": ["NFRegister", "NFDeregister", "HeartBeat", "Discovery"],
    "ausf": ["UEAuthentication"],
    "udm": ["Authentication", "Subscriber", "Auth Info"],
    "pcf": ["Policy", "SM Policy", "AM Policy", "Update Policy"],
}

# ---------- helpers ----------

def capture_prefix(line: str) -> Optional[str]:
    """Return the log prefix (including colour codes) if present."""

    esc = r"\x1b\[[0-9;]*m"
    level = re.compile(rf"(?:{esc})*(DEBUG|INFO|WARN|ERROR|FATAL)(?:{esc})*:\s*")
    m = level.search(line)
    if m:
        return line[: m.end()]
    ts = re.compile(rf"^(?:{esc})*\d{{2}}/\d{{2}}\s+\d{{2}}:\d{{2}}:\d{{2}}\.\d{{3}}(?:{esc})*:\s*")
    m2 = ts.match(line)
    if m2:
        return m2.group(0)
    return None

def _mutate_id(value: str) -> str:
    if value.isdigit():
        j = random.randrange(len(value))
        d = str((int(value[j]) + random.randint(1,8)) % 10)
        return value[:j] + d + value[j+1:]
    if re.match(r"\d+\.\d+\.\d+\.\d+$", value):
        parts = value.split(".")
        k = random.randrange(4)
        parts[k] = str((int(parts[k]) + random.randint(1,50)) % 254 or 1)
        return ".".join(parts)
    return value + random.choice("xyz")

def inject_params(fmt: str, ids: Dict[str, str], conflict_rate: float = 0.15) -> str:
    out = []
    i = 0
    for m in PRINTF_PATTERN.finditer(fmt):
        out.append(fmt[i:m.start()])
        conv = m.group(0)[-1]
        conflict = random.random() < conflict_rate
        def pick_or_mutate(key, fallback):
            v = ids.get(key, fallback)
            return _mutate_id(v) if conflict else v

        if conv in "diuoxX":
            out.append(str(int(ids.get("psi", random.randint(1, 15)))))
        elif conv in "fFeEgGaA":
            out.append(f"{random.uniform(0.0, 1000.0):.3f}")
        elif conv == "c":
            out.append(random.choice(string.ascii_letters))
        elif conv == "s":
            if re.search(r"imsi|supi", fmt, re.I):
                out.append(pick_or_mutate("imsi", "001010123456789"))
            elif re.search(r"\bteid\b", fmt, re.I):
                out.append(pick_or_mutate("teid", str(random.randint(1000, 99999))))
            elif re.search(r"\bip\b", fmt, re.I):
                out.append(pick_or_mutate("ue_ip", "10.45.0.2"))
            elif re.search(r"\b(apn|dnn)\b", fmt, re.I):
                out.append(pick_or_mutate("apn", "internet"))
            else:
                out.append(random.choice(["ok","failed","timeout","N2","N11","N4","PFCP","SM-Policy","HTTP/2","SBI"]))
        elif conv == "p":
            out.append(hex(random.randrange(0x1000, 0xFFFFF)))
        else:
            out.append("X")
        i = m.end()
    out.append(fmt[i:])
    return "".join(out)

def make_log_line(template: Dict, ids: Dict[str, str], ts: dt.datetime, prefix_copy: Optional[str]) -> str:
    msg = inject_params(template["fmt"], ids)
    if prefix_copy:
        base = prefix_copy
    else:
        base = f"{ts:%m/%d %H:%M:%S.%f}"[:-3] + f": [{template['src'].split('/')[1]}] {template['level'].upper()}: "
    return base + msg

def pick_templates(catalog_nf: List[Dict], keywords: List[str], k: int = 6) -> List[Dict]:
    pool = [t for t in catalog_nf if any(w.lower() in t["fmt"].lower() for w in keywords)]
    if len(pool) < max(3, k//2):
        pool = catalog_nf
    random.shuffle(pool)
    return pool[:k]

# ---------- existing anomalies (per-NF) ----------

def order_gap(lines: List[str], nf: str) -> List[str]:
    out = lines[:]
    if len(out) > 10:
        i = random.randrange(0, len(out)-5)
        window = out[i:i+5]
        random.shuffle(window)
        out[i:i+5] = window
    return _remove_mandatory(out, nf)

def _remove_mandatory(out: List[str], nf: str) -> List[str]:
    keys = MANDATORY_KEYWORDS.get(nf, [])
    for k in keys:
        for i, line in enumerate(list(out)):
            if k.lower() in line.lower():
                del out[i]
                return out
    return out

def missing_step(lines: List[str], nf: str) -> List[str]:
    return _remove_mandatory(lines[:], nf)

def time_skew(lines: List[str]) -> List[str]:
    out = []
    skew = False
    for ln in lines:
        m = TIMESTAMP_RE.search(ln)
        if not m:
            out.append(ln); continue
        if not skew and random.random() < 0.5:
            skew = True
            try:
                d, t = m.group("date"), m.group("time")
                ts = dt.datetime.strptime(f"{d} {t}", "%m/%d %H:%M:%S.%f")
                ts2 = ts - dt.timedelta(seconds=random.uniform(1.0, 3.0))
                ln = ln.replace(f"{d} {t}", f"{ts2:%m/%d %H:%M:%S.%f}"[:-3])
            except Exception:
                pass
        out.append(ln)
    return out

def conflict_ids(lines: List[str], ids: Dict[str, str]) -> List[str]:
    out = lines[:]
    if not out: return out
    picks = sorted(random.sample(range(len(out)), min(3, len(out))))
    for idx in picks:
        ln = out[idx]
        ln = re.sub(r"\b(imsi|supi)\s*[:= -]?\s*\d{5,15}\b",
                    f"IMSI {_mutate_id(ids.get('imsi','001010123456789'))}", ln, flags=re.I)
        ln = re.sub(r"(\d+\.\d+\.\d+\.\d+)", _mutate_id(ids.get('ue_ip','10.45.0.2')), ln)
        out[idx] = ln
    return out

def storm(lines: List[str], ids: Dict[str, str], catalog_nf: List[Dict]) -> List[str]:
    out = lines[:]
    prefix = capture_prefix(out[0]) if out else None
    err_like = [t for t in catalog_nf if t["level"] in ("error", "warn")]
    if not err_like: err_like = catalog_nf
    k = min(10, len(err_like))
    tsb = dt.datetime.now()
    burst = [make_log_line(random.choice(err_like), ids, tsb + dt.timedelta(milliseconds=40*i), prefix) for i in range(k)]
    pos = len(out)//3
    out[pos:pos] = burst
    return out

def schema_drift(lines: List[str]) -> List[str]:
    out = []
    for ln in lines:
        parts = ln.split(": ")
        if len(parts) < 2:
            out.append(ln); continue
        head = ": ".join(parts[:-1]) + ": "
        tail = parts[-1]
        kvs = re.findall(r"([A-Za-z][A-Za-z0-9_\-]*)\s*=\s*([^, ]+)", tail)
        if not kvs:
            out.append(ln); continue
        kvs = list(kvs)
        random.shuffle(kvs)
        if random.random() < 0.5 and len(kvs) > 1:
            kvs.pop(random.randrange(len(kvs)))
        if random.random() < 0.3 and kvs:
            kvs.append(random.choice(kvs))
        sep = random.choice([", ", "  ", " | ", "; "])
        eq = random.choice(["=", ":", " = ", " : "])
        if random.random() < 0.25:
            i = random.randrange(len(kvs))
            k, v = kvs[i]
            kvs[i] = (k.replace("i","i\u200d"), v)
        new_tail = sep.join([f"{k}{eq}{v}" for k,v in kvs])
        out.append(head + new_tail)
    return out

def truncate_tail(lines: List[str]) -> List[str]:
    out = []
    for ln in lines:
        if random.random() < 0.25 and len(ln) > 40:
            cut = random.randrange(35, min(len(ln), 160))
            out.append(ln[:cut])
        else:
            out.append(ln)
    return out

def rate_spike(lines: List[str]) -> List[str]:
    out = lines[:]
    if len(out) < 4: return out
    i = random.randrange(0, len(out)-3)
    burst = out[i:i+3]
    out[i:i] = burst * random.randint(2,5)
    return out

def level_flip(lines: List[str]) -> List[str]:
    out = []
    for ln in lines:
        m = LEVEL_TAG.search(ln)
        if m and random.random() < 0.35:
            out.append(LEVEL_TAG.sub(lambda mm: mm.group(1) + random.choice(["ERROR","WARN","INFO"]), ln, count=1))
        else:
            out.append(ln)
    return out

def range_fuzz(lines: List[str]) -> List[str]:
    out = []
    for ln in lines:
        ln2 = re.sub(r"\b(\d{1,3})\b", lambda m: str(min(65535, max(0, int(m.group(1)) + random.randint(-5, 500)))), ln)
        out.append(ln2)
    return out

# ---------- new advanced, NF-aware anomalies (source-driven injection) ----------

def pfcp_timer_edge(nf: str, ids: Dict[str,str], catalog_nf: List[Dict], prefix: Optional[str]) -> List[str]:
    """SMF/UPF: Build a short story around PFCP Association/Session timeout/retry."""
    if nf not in ("smf","upf"):
        return []
    kws = ["PFCP", "Association", "Session", "Heartbeat", "timeout", "retry", "N4"]
    seq = pick_templates(catalog_nf, kws, k=8)
    tsb = dt.datetime.now()
    return [make_log_line(t, ids, tsb + dt.timedelta(milliseconds=60*i), prefix) for i,t in enumerate(seq)]

def sbi_http_anomaly(nf: str, ids: Dict[str,str], catalog_nf: List[Dict], prefix: Optional[str]) -> List[str]:
    """Any NF: Burst of SBI HTTP status anomalies (4xx/5xx) mixed with normal."""
    kws = ["HTTP", "SBI", "N11", "N8", "N1N2", "Nsmf", "Nudm", "Nausf", "Nnrf", "status", "code"]
    seq = pick_templates(catalog_nf, kws, k=6)
    tsb = dt.datetime.now()
    return [make_log_line(t, ids, tsb + dt.timedelta(milliseconds=55*i), prefix) for i,t in enumerate(seq)]

def association_flap(nf: str, ids: Dict[str,str], catalog_nf: List[Dict], prefix: Optional[str]) -> List[str]:
    """NRF/SMF/UPF: Register/Deregister/Register oscillation."""
    if nf not in ("nrf","smf","upf","amf"):
        return []
    kws = ["Register", "Deregister", "NFRegister", "NFDeregister", "Association"]
    seq = pick_templates(catalog_nf, kws, k=6)
    tsb = dt.datetime.now()
    return [make_log_line(t, ids, tsb + dt.timedelta(milliseconds=70*i), prefix) for i,t in enumerate(seq)]

def heartbeat_drop(nf: str, ids: Dict[str,str], catalog_nf: List[Dict], prefix: Optional[str]) -> List[str]:
    """NRF/PFCP heartbeat missing or delayed."""
    kws = ["HeartBeat", "timeout", "Timer", "retransmit"]
    seq = pick_templates(catalog_nf, kws, k=5)
    tsb = dt.datetime.now()
    return [make_log_line(t, ids, tsb + dt.timedelta(milliseconds=80*i), prefix) for i,t in enumerate(seq)]

def policy_churn(nf: str, ids: Dict[str,str], catalog_nf: List[Dict], prefix: Optional[str]) -> List[str]:
    """PCF: Rapid SM/AM policy updates/revokes."""
    if nf != "pcf":
        return []
    kws = ["Policy", "SM Policy", "Update", "Delete", "Install", "Decision"]
    seq = pick_templates(catalog_nf, kws, k=7)
    tsb = dt.datetime.now()
    return [make_log_line(t, ids, tsb + dt.timedelta(milliseconds=45*i), prefix) for i,t in enumerate(seq)]

def nas_security_mismatch(nf: str, ids: Dict[str,str], catalog_nf: List[Dict], prefix: Optional[str]) -> List[str]:
    """AMF: Authentication/Security Mode Command anomalies."""
    if nf != "amf":
        return []
    kws = ["Security", "Authentication", "NAS", "Integrity", "Ciphering", "KAMF"]
    seq = pick_templates(catalog_nf, kws, k=7)
    tsb = dt.datetime.now()
    return [make_log_line(t, ids, tsb + dt.timedelta(milliseconds=65*i), prefix) for i,t in enumerate(seq)]

def duplicate_pdr_far(nf: str, ids: Dict[str,str], catalog_nf: List[Dict], prefix: Optional[str]) -> List[str]:
    """UPF: Duplicate rule installs (PDR/FAR/QER)."""
    if nf != "upf":
        return []
    kws = ["PDR", "FAR", "QER", "Create", "Update"]
    seq = pick_templates(catalog_nf, kws, k=6)
    tsb = dt.datetime.now()
    lines = [make_log_line(t, ids, tsb + dt.timedelta(milliseconds=50*i), prefix) for i,t in enumerate(seq)]
    # duplicate a subspan
    if lines:
        dup = lines[max(0,len(lines)//3-1):len(lines)//3+2]
        lines[len(lines)//2:len(lines)//2] = dup
    return lines

def zero_qer_bitrate(nf: str, ids: Dict[str,str], catalog_nf: List[Dict], prefix: Optional[str]) -> List[str]:
    """UPF: Zero bitrate QER to simulate policy error while message bodies stay legit."""
    if nf != "upf":
        return []
    kws = ["QER", "bitrate", "MBR", "GBR", "QFI"]
    seq = pick_templates(catalog_nf, kws, k=5)
    tsb = dt.datetime.now()
    base = [make_log_line(t, ids, tsb + dt.timedelta(milliseconds=55*i), prefix) for i,t in enumerate(seq)]
    # fuzz small numeric fields downwards
    out = []
    for ln in base:
        ln2 = re.sub(r"\b(\d{2,5})\b", lambda m: "0" if random.random()<0.4 else m.group(1), ln)
        out.append(ln2)
    return out

ADVANCED_FAMILIES = [
    ("pfcp_timer_edge", pfcp_timer_edge),
    ("sbi_http_anomaly", sbi_http_anomaly),
    ("association_flap", association_flap),
    ("heartbeat_drop", heartbeat_drop),
    ("policy_churn", policy_churn),
    ("nas_security_mismatch", nas_security_mismatch),
    ("duplicate_pdr_far", duplicate_pdr_far),
    ("zero_qer_bitrate", zero_qer_bitrate),
]
