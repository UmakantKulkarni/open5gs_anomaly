import json
import re
from collections import defaultdict
from difflib import SequenceMatcher
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from .tagger import Tagger, FieldTag

# Verb / phase trigger hints
VERB_HINTS = [
    "Request",
    "Response",
    "Create",
    "Update",
    "Delete",
    "Register",
    "Deregister",
    "Association",
    "Session",
    "Authentication",
    "Security",
    "Policy",
]

INTERFACE_HINTS = [
    "PFCP",
    "SBI",
    "N11",
    "N4",
    "NAS",
    "PDR",
    "FAR",
    "QER",
    "HTTP",
    "Nudm",
    "Nausf",
    "Nnrf",
    "Nsmf",
    "status",
]

IMPORTANT_TOKENS = {t.lower() for t in VERB_HINTS + INTERFACE_HINTS}

TRIGGERS = {t.lower() for t in VERB_HINTS}


_TAGGER = Tagger()

# Only retain semantically useful tag types.  Generic matches such as
# plain numbers or hexadecimal blobs lead to a combinatorial explosion of
# candidate phrases and slow model generation.
VALID_TAGS = {
    FieldTag.SBI_SERVICE,
    FieldTag.NAS_MSG,
    FieldTag.NGAP_MSG,
    FieldTag.PFCP_MSG,
    FieldTag.CALLFLOW_STEP,
    FieldTag.PROCEDURE_NAME,
}

def _read_lines(p: Path) -> List[str]:
    try:
        return p.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        with open(p, "r", errors="ignore") as fh:
            return fh.read().splitlines()


def _tokenise(line: str) -> List[str]:
    """Tokenise ``line`` while skipping purely numeric fragments.

    Previous iterations treated any contiguous alphanumeric sequence as a
    token, which meant that timestamps and counters flooded the candidate
    phrase list.  Requiring the first character to be alphabetic (or an
    underscore/slash) filters out standalone numbers and keeps the focus on
    semantic words.
    """

    return re.findall(r"[A-Za-z_/][A-Za-z0-9_/]*", line)


def _fuzzy_match(a: str, b: str) -> float:
    return SequenceMatcher(None, a, b).ratio()


def _merge_candidates(cands: Dict[str, Dict]) -> Dict[str, Dict]:
    merged: Dict[str, Dict] = {}
    for key, entry in cands.items():
        found = None
        for mk, me in merged.items():
            if _fuzzy_match(key, mk) > 0.85:
                found = me
                break
        if found:
            found["positions"].extend(entry["positions"])
            found["tokens"].update(entry["tokens"])
        else:
            merged[key] = entry
    return merged


def _build_phases(cands: Dict[str, Dict]) -> List[Tuple[int, Dict]]:
    out: List[Tuple[int, Dict]] = []
    for entry in cands.values():
        freq = len(entry["positions"])
        if freq < 1:
            continue
        first_pos = min(entry["positions"])
        avg = sum(entry["positions"]) / freq
        var = sum((p - avg) ** 2 for p in entry["positions"]) / freq if freq > 1 else 0.0
        weight = freq / (1 + var)
        name = entry["name"].strip()
        pattern = r"\\b" + r"\\s+".join(re.escape(w) for w in name.split()) + r"\\b"
        phase = {
            "name": name,
            "pattern": pattern,
            "tokens": sorted(entry["tokens"] | {w.lower() for w in name.split()}),
            "weight": round(weight, 3),
            "evidence": freq,
        }
        out.append((first_pos, phase))
    out.sort(key=lambda x: x[0])
    return out


def mine_phases(nf: str, files: List[Path]) -> Optional[Dict]:
    lines: List[str] = []
    for p in files:
        lines.extend(_read_lines(p))
    if len(lines) < 5:
        return None
    candidates: Dict[str, Dict] = {}
    for idx, ln in enumerate(lines):
        words = _tokenise(ln)
        tag_tokens = {val.lower() for _, val in _TAGGER.find(ln, VALID_TAGS)}
        filtered_words = [w for w in words if w.lower() in IMPORTANT_TOKENS]
        combined = filtered_words + list(tag_tokens)
        for i, w in enumerate(combined):
            wl = w.lower()
            if wl in TRIGGERS or wl in IMPORTANT_TOKENS or wl in tag_tokens:
                tokens = []
                for back in (i - 2, i - 1, i):
                    if 0 <= back < len(combined):
                        tok = combined[back]
                        if tok:
                            tokens.append(tok)
                phrase = " ".join(tokens)
                key = phrase.lower()
                entry = candidates.setdefault(key, {"name": phrase, "positions": [], "tokens": set()})
                entry["positions"].append(idx)
                entry["tokens"].update(tag_tokens | {tok.lower() for tok in filtered_words})
    merged = _merge_candidates(candidates)
    phases = _build_phases(merged)
    if not phases:
        return None
    return {"nf": nf, "phases": [ph for _, ph in phases]}


def model_path(out_dir: Path, nf: str) -> Path:
    return out_dir / f"{nf.lower()}_learned_phases.json"


def load_or_build(nf: str, files: List[Path], out_dir: Path, learn: bool = True, rebuild: bool = False) -> Optional[Dict]:
    if not learn:
        return None
    p = model_path(out_dir, nf)
    if p.exists() and not rebuild:
        try:
            return json.loads(p.read_text())
        except Exception:
            pass
    model = mine_phases(nf, files)
    if model:
        try:
            p.write_text(json.dumps(model, indent=2))
        except Exception:
            pass
    return model
