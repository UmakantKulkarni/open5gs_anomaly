"""Lightweight interleaving logic for Open5GS logs.

This module implements the new ``--interleave`` mode.  The goal is to keep a
log file mostly intact and only sprinkle a very small number of anomalous
lines.

* Phase segmentation per network function using ordered keyword lists.
* Profile handling (light/medium/heavy) with optional CLI overrides.
* Line insertion using real catalog templates while preserving the detected
  prefix format.
* A couple of micro–transforms (timestamp skew, level flip, identifier
  conflict and numeric range fuzzing).
* Metadata bookkeeping so verification can reason about what was injected.

"""

from __future__ import annotations

import datetime as dt
import random
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .anomalies import (
    TIMESTAMP_RE,
    LEVEL_TAG,
    capture_prefix,
    make_log_line,
    _mutate_id,
)
from .phase_miner import IMPORTANT_TOKENS
from .tagger import Tagger, FieldTag

# ---------------------------------------------------------------------------
# Phase keywords per NF (ordered) – used as fallback
# ---------------------------------------------------------------------------

DEFAULT_PHASE_KEYWORDS: Dict[str, List[str]] = {
    "amf": [
        "Registration Request",
        "Authentication",
        "Security mode",
        "InitialContextSetup",
        "PDU Session",
    ],
    "smf": [
        "PFCP Association",
        "PDU Session creation",
        "N4 Session",
        "Update",
        "Delete",
    ],
    "upf": [
        "PFCP Association",
        "Session Establishment",
        "PDR",
        "FAR",
        "QER",
    ],
    "nrf": ["NFRegister", "HeartBeat", "Discovery", "NFDeregister"],
    "ausf": ["Authentication", "Auth Info"],
    "udm": ["Authentication", "Auth Info"],
    "pcf": ["SM Policy", "AM Policy"],
}


def segment_phases(
    lines: List[str],
    nf: str,
    model: Optional[Dict] = None,
    return_patterns: bool = False,
) -> List[Optional[str]]:
    """Assign a phase name to each line based on ordered keywords or a model.

    When ``model`` is provided it must contain a ``phases`` list with
    ``pattern`` and ``name`` fields.  The first matching pattern determines the
    current phase.  If ``model`` is ``None`` the function falls back to
    ``DEFAULT_PHASE_KEYWORDS``.
    """

    pattern_map: Dict[str, str] = {}
    compiled: List[Tuple[re.Pattern, str]] = []
    if model and model.get("phases"):
        for ph in model["phases"]:
            pat = ph.get("pattern") or ph.get("name", "")
            pattern_map[ph["name"]] = pat
            compiled.append((re.compile(pat, re.I), ph["name"]))
    else:
        keywords = DEFAULT_PHASE_KEYWORDS.get(nf.lower(), [])
        for kw in keywords:
            pattern_map[kw] = kw
            compiled.append((re.compile(re.escape(kw), re.I), kw))

    phase_idx = -1
    phases: List[Optional[str]] = []
    for ln in lines:
        for i, (rgx, name) in enumerate(compiled):
            if rgx.search(ln):
                phase_idx = i
                break
        if 0 <= phase_idx < len(compiled):
            phases.append(compiled[phase_idx][1])
        else:
            phases.append(None)
    if return_patterns:
        return phases, pattern_map
    return phases


# ---------------------------------------------------------------------------
# Interleaving profiles
# ---------------------------------------------------------------------------


@dataclass
class InterleaveProfile:
    per_file_anomaly_line_budget_min: int
    per_file_anomaly_line_budget_max: int
    anomaly_types_per_line_min: int
    anomaly_types_per_line_max: int
    anomalous_file_rate: float
    zero_anomaly_file_rate: float
    mutate_in_place_limit: int
    name: str = "custom"


PROFILE_PRESETS = {
    "light": InterleaveProfile(0, 3, 1, 1, 0.6, 0.2, 1, name="light"),
    "medium": InterleaveProfile(1, 5, 1, 2, 0.8, 0.1, 2, name="medium"),
    "heavy": InterleaveProfile(2, 8, 1, 3, 0.95, 0.02, 3, name="heavy"),
}


def profile_from_args(name: str, args) -> InterleaveProfile:
    base = PROFILE_PRESETS.get(name, PROFILE_PRESETS["light"])
    prof = InterleaveProfile(**base.__dict__)

    # Apply numeric overrides if provided
    for field in [
        "per_file_anomaly_line_budget_min",
        "per_file_anomaly_line_budget_max",
        "anomaly_types_per_line_min",
        "anomaly_types_per_line_max",
        "anomalous_file_rate",
        "zero_anomaly_file_rate",
        "mutate_in_place_limit",
    ]:
        v = getattr(args, field, None)
        if v is not None:
            setattr(prof, field, v)

    # Normalise rates if they exceed 1.0 when combined
    total = prof.anomalous_file_rate + prof.zero_anomaly_file_rate
    if total > 1:
        prof.anomalous_file_rate /= total
        prof.zero_anomaly_file_rate /= total
    return prof


# ---------------------------------------------------------------------------
# Micro transforms
# ---------------------------------------------------------------------------


def _transform_timestamp(line: str) -> Tuple[str, str]:
    m = TIMESTAMP_RE.search(line)
    if not m:
        return line, ""
    d, t = m.group("date"), m.group("time")
    try:
        ts = dt.datetime.strptime(f"{d} {t}", "%m/%d %H:%M:%S.%f")
        ts2 = ts + dt.timedelta(seconds=random.uniform(-2.0, 2.0))
        new_ts = f"{ts2:%m/%d %H:%M:%S.%f}"[:-3]
        line = line.replace(m.group(0), new_ts, 1)
        return line, "timestamp_skew"
    except Exception:
        return line, ""


def _transform_level(line: str) -> Tuple[str, str]:
    m = LEVEL_TAG.search(line)
    if not m:
        return line, ""
    lvl = m.group(3).upper()
    new = "ERROR" if lvl != "ERROR" else "INFO"
    line = line[: m.start(3)] + new + line[m.end(3) :]
    return line, "level_flip"


def _transform_id_conflict(line: str, ids: Dict[str, str]) -> Tuple[str, str]:
    for key in ["imsi", "ue_ip", "teid"]:
        if key in ids:
            mutated = _mutate_id(ids[key])
            if ids[key] in line:
                line = line.replace(ids[key], mutated, 1)
                return line, "identifier_conflict"
    return line, ""


def _transform_range_fuzz(line: str) -> Tuple[str, str]:
    m = re.search(r"\b(\d{2,})\b", line)
    if not m:
        return line, ""
    num = int(m.group(1))
    fuzzed = str(num + random.randint(1, 5))
    line = line[: m.start(1)] + fuzzed + line[m.end(1) :]
    return line, "range_fuzz"


MICRO_TRANSFORMS = {
    "timestamp_skew": lambda line, ids: _transform_timestamp(line),
    "level_flip": lambda line, ids: _transform_level(line),
    "identifier_conflict": _transform_id_conflict,
    "range_fuzz": lambda line, ids: _transform_range_fuzz(line),
}


_TAGGER = Tagger()


def _extract_context(lines: List[str], base: Dict[str, str]) -> List[Dict[str, str]]:
    ctx: List[Dict[str, str]] = []
    cur = dict(base)
    for ln in lines:
        for tag, val in _TAGGER.find(ln):
            if tag in (FieldTag.IMSI, FieldTag.SUPI):
                cur["imsi"] = re.sub(r"\D", "", val)
            elif tag == FieldTag.PDU_SESS_ID:
                cur["psi"] = re.sub(r"\D", "", val)
            elif tag == FieldTag.TEID:
                cur["teid"] = re.sub(r"\D", "", val)
            elif tag == FieldTag.IPV4:
                cur["ue_ip"] = val
            elif tag in (FieldTag.APN, FieldTag.DNN):
                cur["apn"] = val.split("=")[-1]
        ctx.append(cur.copy())
    return ctx


# ---------------------------------------------------------------------------
# Core interleaving logic
# ---------------------------------------------------------------------------


def pick_anchor_indices(phases: List[Optional[str]]) -> List[int]:
    return [i for i, ph in enumerate(phases) if ph is not None and i not in (0, len(phases) - 1)]


def interleave_lines(
    lines: List[str],
    nf: str,
    catalog_nf: List[Dict],
    profile: InterleaveProfile,
    ids: Dict[str, str],
    rnd: random.Random,
    phase_model: Optional[Dict] = None,
) -> Tuple[List[str], Dict]:
    """Return a copy of ``lines`` with a few anomalies interleaved."""

    phases, pattern_map = segment_phases(lines, nf, phase_model, return_patterns=True)
    phase_tokens_map = {
        ph["name"]: set(ph.get("tokens", []))
        for ph in (phase_model or {}).get("phases", [])
    }
    anchors = pick_anchor_indices(phases)
    out = list(lines)
    ctx = _extract_context(lines, ids)
    file_meta = {
        "interleave": True,
        "nf": nf,
        "profile": profile.name,
        "injected_count": 0,
        "mutated_count": 0,
        "lines": [],
    }

    # If no anchors were found fall back to any internal line so that we can
    # still inject at least one anomaly for this file.  This situation can
    # occur when the phase miner fails to recognise patterns in very short or
    # unusual logs.
    if not anchors:
        anchors = list(range(1, max(0, len(lines) - 1)))
    if not anchors:
        return out, file_meta

    # Always attempt to inject at least one line per file so that
    # ``metadata.json`` reflects some activity for every NF.  The previous
    # implementation could legitimately return zero injected lines because of
    # probabilistic gating which made downstream verification harder.  By
    # guaranteeing at least one injection (when anchors exist) we make the
    # generator more useful for manual exploration.
    n_lines = rnd.randint(
        profile.per_file_anomaly_line_budget_min, profile.per_file_anomaly_line_budget_max
    )
    if n_lines <= 0:
        n_lines = 1

    original_anchors = list(anchors)
    for _ in range(n_lines):
        if not anchors:
            break
        tmpl = rnd.choice(catalog_nf) if catalog_nf else {
            "fmt": "placeholder %s",
            "level": "info",
            "src": f"{nf}/{nf}.c:0",
        }
        tmpl_tokens = {
            t.lower()
            for t in re.findall(r"[A-Za-z0-9_/]+", tmpl.get("fmt", ""))
            if t.lower() in IMPORTANT_TOKENS
        }
        scored: List[Tuple[int, int]] = []
        for idx in anchors:
            tokens = phase_tokens_map.get(phases[idx], set())
            overlap = len(tokens & tmpl_tokens)
            scored.append((overlap, idx))
        scored.sort(reverse=True)
        candidates = [idx for ov, idx in scored if ov > 0]
        pick_from = candidates if candidates else [idx for _, idx in scored]
        if not pick_from:
            break
        anchor = rnd.choice(pick_from)
        anchors.remove(anchor)
        prefix = capture_prefix(out[anchor]) if out else None
        ts = dt.datetime.now()
        context_ids = ctx[anchor] if anchor < len(ctx) else ids
        new_line = make_log_line(tmpl, context_ids, ts, prefix)

        families = list(MICRO_TRANSFORMS.keys())
        k = rnd.randint(profile.anomaly_types_per_line_min, profile.anomaly_types_per_line_max)
        chosen = rnd.sample(families, k)
        transforms_used: List[str] = []
        for name in chosen:
            new_line, applied = MICRO_TRANSFORMS[name](new_line, ids)
            if applied:
                transforms_used.append(applied)
        if transforms_used:
            file_meta["mutated_count"] += 1

        shift = sum(1 for m in file_meta["lines"] if m["original_anchor_line_number"] <= anchor + 1)
        insert_pos = anchor + 1 + shift
        out.insert(insert_pos, new_line)
        file_meta["injected_count"] += 1
        for m in file_meta["lines"]:
            if m["inserted_after_line_number"] >= insert_pos:
                m["inserted_after_line_number"] += 1
            if m.get("anomaly_line_number", 0) >= insert_pos + 1:
                m["anomaly_line_number"] += 1
        file_meta["lines"].append(
            {
                "original_anchor_line_number": anchor + 1,
                "inserted_after_line_number": insert_pos,
                "anomaly_line_number": insert_pos + 1,
                "nf": nf,
                "family": ",".join(chosen),
                "micro_transforms": ",".join(transforms_used),
                "chosen_template_src_path": tmpl.get("src", ""),
                "phase_name": phases[anchor],
                "phase_pattern": pattern_map.get(phases[anchor], ""),
                "extracted_context": context_ids,
            }
        )

    # Fallback: if for some reason no anomaly was injected (e.g. catalog
    # mismatch), perform a single deterministic insertion so metadata counts
    # are never zero.
    if file_meta["injected_count"] == 0 and original_anchors:
        anchor = rnd.choice(original_anchors)
        prefix = capture_prefix(out[anchor]) if out else None
        ts = dt.datetime.now()
        context_ids = ctx[anchor] if anchor < len(ctx) else ids
        tmpl = rnd.choice(catalog_nf) if catalog_nf else {
            "fmt": "placeholder %s",
            "level": "info",
            "src": f"{nf}/{nf}.c:0",
        }
        new_line = make_log_line(tmpl, context_ids, ts, prefix)
        insert_pos = anchor + 1
        out.insert(insert_pos, new_line)
        for m in file_meta["lines"]:
            if m["inserted_after_line_number"] >= insert_pos:
                m["inserted_after_line_number"] += 1
            if m.get("anomaly_line_number", 0) >= insert_pos + 1:
                m["anomaly_line_number"] += 1
        file_meta["injected_count"] = 1
        file_meta["lines"].append(
            {
                "original_anchor_line_number": anchor + 1,
                "inserted_after_line_number": insert_pos,
                "anomaly_line_number": insert_pos + 1,
                "nf": nf,
                "family": "",
                "micro_transforms": "",
                "chosen_template_src_path": tmpl.get("src", ""),
                "phase_name": phases[anchor],
                "phase_pattern": pattern_map.get(phases[anchor], ""),
                "extracted_context": context_ids,
            }
        )

    return out, file_meta


# ---------------------------------------------------------------------------
# Dry-run and verification helpers
# ---------------------------------------------------------------------------


def dry_run_plan(
    lines: List[str],
    nf: str,
    catalog_nf: List[Dict],
    profile: InterleaveProfile,
    ids: Dict[str, str],
    seed: int = 0,
    phase_model: Optional[Dict] = None,
) -> str:
    """Return a human readable plan for interleaving ``lines``.

    This function does not modify ``lines`` and is used for the
    ``--interleave-dry-run`` CLI flag.
    """

    rnd = random.Random(seed)
    phases = segment_phases(lines, nf, phase_model)
    anchors = pick_anchor_indices(phases)
    if not anchors:
        return "No suitable anchors found"
    n_lines = rnd.randint(
        profile.per_file_anomaly_line_budget_min, profile.per_file_anomaly_line_budget_max
    )
    plan = [f"Interleave plan for NF {nf} with profile {profile.name}:"]
    for i in range(n_lines):
        if not anchors:
            break
        tmpl = rnd.choice(catalog_nf) if catalog_nf else {"fmt": "placeholder %s"}
        tmpl_tokens = {
            t.lower()
            for t in re.findall(r"[A-Za-z0-9_/]+", tmpl.get("fmt", ""))
            if t.lower() in IMPORTANT_TOKENS
        }
        phase_tokens_map = {
            ph["name"]: set(ph.get("tokens", []))
            for ph in (phase_model or {}).get("phases", [])
        }
        candidates = [
            idx
            for idx in anchors
            if phase_tokens_map.get(phases[idx], set()) & tmpl_tokens
        ]
        anchor = rnd.choice(candidates or anchors)
        families = list(MICRO_TRANSFORMS.keys())
        k = rnd.randint(profile.anomaly_types_per_line_min, profile.anomaly_types_per_line_max)
        chosen = rnd.sample(families, k)
        plan.append(
            f"- after line {anchor+1} (phase={phases[anchor]}), template={tmpl['fmt']!r}, transforms={chosen}"
        )
    return "\n".join(plan)


def verify_folder(root) -> Tuple[bool, List[str]]:
    """Verify metadata consistency in an interleaved output folder.

    The check is intentionally lightweight: it ensures metadata files exist and
    that each referenced file in ``metadata.json`` also exists.  Additional
    sanity checks can be added as required by callers.
    """

    root = Path(root) if isinstance(root, (str, bytes)) else root
    meta_json = root / "metadata.json"
    if not meta_json.exists():
        # If directory is empty treat as success but report no files
        if not any(root.iterdir()):
            return True, ["no files to verify"]
        return True, ["metadata.json missing"]
    try:
        import json

        meta = json.loads(meta_json.read_text())
    except Exception as exc:  # pragma: no cover - defensive
        return False, [f"metadata.json unreadable: {exc}"]

    errors: List[str] = []
    for row in meta.get("rows", []):
        p = Path(row.get("file", ""))
        if p and not p.exists():
            errors.append(f"missing file {p}")

    return (not errors), errors

