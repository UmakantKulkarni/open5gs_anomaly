import json, re, random, datetime as dt, csv
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .catalog import build_catalog, load_catalog, NF_HINTS
from . import anomalies as A
from . import interleave as IL
from . import phase_miner as PM
from .tagger import Tagger, FieldTag


def detect_nf_from_path(p: Path) -> Optional[str]:
    lower = str(p).lower()
    for nf in NF_HINTS:
        if re.search(rf"[\/_-]{nf}[\/_.-]", lower):
            return nf
    return None


def read_lines(p: Path) -> List[str]:
    try:
        return p.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        with open(p, "r", errors="ignore") as fh:
            return fh.read().splitlines()

_TAGGER = Tagger()


def extract_ids(lines: List[str]) -> Dict[str, str]:
    ids: Dict[str, str] = {}
    for ln in lines:
        for tag, val in _TAGGER.find(ln):
            if tag in (FieldTag.IMSI, FieldTag.SUPI):
                ids.setdefault("imsi", re.sub(r"\D", "", val))
            elif tag == FieldTag.PDU_SESS_ID:
                ids.setdefault("psi", re.sub(r"\D", "", val))
            elif tag == FieldTag.TEID:
                ids.setdefault("teid", re.sub(r"\D", "", val))
            elif tag == FieldTag.IPV4:
                ids.setdefault("ue_ip", val)
            elif tag in (FieldTag.APN, FieldTag.DNN):
                ids.setdefault("apn", val.split("=")[-1])
    return ids


def apply_modes(
    lines: List[str],
    nf: str,
    ids: Dict[str, str],
    catalog_nf: List[Dict],
    modes: List[str],
) -> Tuple[List[str], List[str]]:
    out = lines[:]
    applied: List[str] = []
    for m in modes:
        before = out
        if m == "order_gap":
            out = A.order_gap(out, nf)
        elif m == "missing_step":
            out = A.missing_step(out, nf)
        elif m == "time_skew":
            out = A.time_skew(out)
        elif m == "conflict_ids":
            out = A.conflict_ids(out, ids)
        elif m == "storm":
            out = A.storm(out, ids, catalog_nf)
        elif m == "schema_drift":
            out = A.schema_drift(out)
        elif m == "truncate_tail":
            out = A.truncate_tail(out)
        elif m == "rate_spike":
            out = A.rate_spike(out)
        elif m == "level_flip":
            out = A.level_flip(out)
        elif m == "range_fuzz":
            out = A.range_fuzz(out)
        if out is not before:
            applied.append(m)
    return out, applied


def synthesize_from_source(
    nf: str, catalog_nf: List[Dict], modes: List[str], ids: Dict[str, str]
) -> Tuple[List[str], List[str]]:
    applied: List[str] = []
    lines: List[str] = []
    prefix = None
    base = A.pick_templates(
        catalog_nf,
        ["Session", "Association", "Request", "Response", "Setup", "Create", "Update"],
        k=8,
    )
    tsb = dt.datetime.now()
    lines.extend(
        [A.make_log_line(t, ids, tsb + dt.timedelta(milliseconds=50 * i), prefix) for i, t in enumerate(base)]
    )
    for name, fn in A.ADVANCED_FAMILIES:
        new = fn(nf, ids, catalog_nf, prefix)
        if new:
            lines.extend(new)
            applied.append(name)
    post_modes = [
        m
        for m in modes
        if m
        in {
            "time_skew",
            "rate_spike",
            "level_flip",
            "range_fuzz",
            "schema_drift",
            "truncate_tail",
        }
    ]
    for m in post_modes:
        before = list(lines)
        if m == "time_skew":
            lines = A.time_skew(lines)
        elif m == "rate_spike":
            lines = A.rate_spike(lines)
        elif m == "level_flip":
            lines = A.level_flip(lines)
        elif m == "range_fuzz":
            lines = A.range_fuzz(lines)
        elif m == "schema_drift":
            lines = A.schema_drift(lines)
        elif m == "truncate_tail":
            lines = A.truncate_tail(lines)
        if lines != before:
            applied.append(m)
    return lines, applied


def synthesize_clean_base(nf: str, catalog_nf: List[Dict], ids: Dict[str, str]) -> List[str]:
    prefix = None
    base = A.pick_templates(
        catalog_nf,
        ["Session", "Association", "Request", "Response", "Setup", "Create", "Update"],
        k=6,
    )
    tsb = dt.datetime.now()
    return [
        A.make_log_line(t, ids, tsb + dt.timedelta(milliseconds=40 * i), prefix)
        for i, t in enumerate(base)
    ]


def run(args):
    random.seed(args.seed)
    out_root = Path(args.out_root)
    clean_root = Path(args.clean_root) if args.clean_root else Path("")
    out_root.mkdir(parents=True, exist_ok=True)
    catalog_path = Path(getattr(args, "catalog", "")) if getattr(args, "catalog", None) else out_root / "open5gs_v2.7.2_catalog.json"

    if args.build_catalog or not catalog_path.exists():
        catalog = build_catalog(
            cache_json=catalog_path,
            open5gs_src=Path(args.open5gs_src) if args.open5gs_src else None,
            catalog_url=args.catalog_url,
        )
    else:
        catalog = load_catalog(catalog_path)

    nf_files: Dict[str, List[Path]] = {}
    if clean_root and clean_root.exists():
        for p in clean_root.rglob("*"):
            if p.is_file():
                nf = detect_nf_from_path(p)
                if nf:
                    nf_files.setdefault(nf, []).append(p)

    if getattr(args, "verify_interleaved", False):
        ok, errors = IL.verify_folder(out_root)
        for e in errors:
            print("[verify]", e)
        if not errors:
            print("[verify] no issues found")
        return

    learn_phases = getattr(args, "learn_phases", True)
    rebuild_phases = getattr(args, "rebuild_phases", False)
    phase_models: Dict[str, Dict] = {}
    for nf in catalog.keys():
        files = nf_files.get(nf, [])
        model = PM.load_or_build(nf, files, out_root, learn_phases, rebuild_phases)
        if model:
            phase_models[nf] = model

    if args.all:
        modes = [
            "order_gap",
            "missing_step",
            "time_skew",
            "conflict_ids",
            "storm",
            "schema_drift",
            "truncate_tail",
            "rate_spike",
            "level_flip",
            "range_fuzz",
        ]
    else:
        modes = [m.strip() for m in (args.modes or "").split(",") if m.strip()]
        if not modes:
            modes = ["order_gap", "missing_step", "conflict_ids", "storm", "time_skew"]

    profile = IL.profile_from_args(getattr(args, "interleave_profile", "light"), args)

    if getattr(args, "interleave_dry_run", False):
        if nf_files:
            nf = next(iter(nf_files))
            p = nf_files[nf][0]
            lines = read_lines(p)
            ids = extract_ids(lines)
        else:
            nf = next(iter(catalog))
            ids = {}
            lines = synthesize_clean_base(nf, catalog[nf], ids)
        plan = IL.dry_run_plan(
            lines,
            nf,
            catalog[nf],
            profile,
            ids,
            seed=args.seed,
            phase_model=phase_models.get(nf),
        )
        print(plan)
        return

    if getattr(args, "interleave", False):
        rnd = random.Random(args.seed)
        meta_rows: List[Dict] = []
        start_time = dt.datetime.utcnow().isoformat() + "Z"
        for nf, templates in catalog.items():
            if not templates:
                continue
            if nf in nf_files and not args.source_only:
                for b in range(1, args.batches + 1):
                    batch_dir = out_root / nf.lower() / f"batch_{b:03d}_{nf.lower()}"
                    batch_dir.mkdir(parents=True, exist_ok=True)
                    for f in nf_files[nf]:
                        lines = read_lines(f)
                        ids = extract_ids(lines)
                        new_lines, meta = IL.interleave_lines(
                            lines,
                            nf,
                            templates,
                            profile,
                            ids,
                            rnd,
                            phase_models.get(nf),
                        )
                        out_path = batch_dir / f"{nf}_{f.name}"
                        out_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
                        meta.update({"file": str(out_path), "batch": f"batch_{b:03d}"})
                        meta_rows.append(meta)
            if args.source_only or getattr(args, "interleave_source_only", False):
                for b in range(1, args.source_batches + 1):
                    batch_dir = out_root / nf.lower() / f"src_batch_{b:03d}_{nf.lower()}"
                    batch_dir.mkdir(parents=True, exist_ok=True)
                    ids: Dict[str, str] = {}
                    clean = synthesize_clean_base(nf, templates, ids)
                    new_lines, meta = IL.interleave_lines(
                        clean,
                        nf,
                        templates,
                        profile,
                        ids,
                        rnd,
                        phase_models.get(nf),
                    )
                    out_path = batch_dir / f"{nf}_src_batch_{b:03d}.log"
                    out_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
                    meta.update({"file": str(out_path), "batch": f"src_batch_{b:03d}"})
                    meta_rows.append(meta)
        # Persist any learned phase models alongside the generated logs so
        # that downstream consumers can inspect the phase boundaries used
        # during interleaving.  This mirrors the files that are normally
        # cached next to the catalog but keeps the output folder
        # self‑contained.
        for nf, model in phase_models.items():
            try:
                file_path = out_root / f"{nf}_learned_phases.json"
                file_path.write_text(
                    json.dumps(model, indent=2), encoding="utf-8"
                )
            except Exception:
                pass

        meta_json = out_root / "metadata.json"
        meta_csv = out_root / "metadata.csv"
        meta = {
            "generated_at_utc": start_time,
            "interleave_profile": profile.__dict__,
            "rows": meta_rows,
        }
        meta_json.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        with open(meta_csv, "w", newline="", encoding="utf-8") as fh:
            fieldnames = [
                "file",
                "batch",
                "nf",
                "profile",
                "injected_count",
                "mutated_count",
                "details",
            ]
            w = csv.DictWriter(fh, fieldnames=fieldnames)
            w.writeheader()
            for m in meta_rows:
                if m.get("lines"):
                    for ln in m["lines"]:
                        details = ";".join(
                            f"{k}={v}" for k, v in ln.items() if k != "extracted_context"
                        )
                        w.writerow(
                            {
                                "file": m.get("file"),
                                "batch": m.get("batch"),
                                "nf": m.get("nf"),
                                "profile": m.get("profile"),
                                "injected_count": m.get("injected_count"),
                                "mutated_count": m.get("mutated_count"),
                                "details": details,
                            }
                        )
                else:
                    w.writerow(
                        {
                            "file": m.get("file"),
                            "batch": m.get("batch"),
                            "nf": m.get("nf"),
                            "profile": m.get("profile"),
                            "injected_count": m.get("injected_count"),
                            "mutated_count": m.get("mutated_count"),
                            "details": "",
                        }
                    )
        print(f"[META] Wrote {meta_json} and {meta_csv}")
        return

    # Legacy pipeline
    meta_rows: List[Dict] = []
    meta_id = 0
    start_time = dt.datetime.utcnow().isoformat() + "Z"
    for nf, templates in catalog.items():
        if not templates:
            continue
        if nf in nf_files and not args.source_only:
            for b in range(1, args.batches + 1):
                batch_dir = out_root / nf.lower() / f"batch_{b:03d}_{nf.lower()}"
                batch_dir.mkdir(parents=True, exist_ok=True)
                for f in nf_files[nf]:
                    lines = read_lines(f)
                    ids = extract_ids(lines)
                    mutated, applied = apply_modes(lines, nf, ids, catalog[nf], modes)
                    if len(mutated) < max(10, len(lines) // 2) and catalog[nf]:
                        prefix = A.capture_prefix(lines[0]) if lines else None
                        tsb = dt.datetime.now()
                        for i in range(min(4, len(catalog[nf]))):
                            mutated.insert(
                                0,
                                A.make_log_line(
                                    random.choice(catalog[nf]),
                                    ids,
                                    tsb + dt.timedelta(milliseconds=5 * i),
                                    prefix,
                                ),
                            )
                    out_path = batch_dir / f"{nf}_{f.name}"
                    out_path.write_text("\n".join(mutated) + "\n", encoding="utf-8")
                    meta_id += 1
                    meta_rows.append(
                        {
                            "anomaly_id": meta_id,
                            "batch": f"batch_{b:03d}",
                            "nf": nf.lower(),
                            "source": "clean+source",
                            "modes": ",".join(applied),
                            "file": str(out_path),
                            "notes": "Applied to clean log",
                        }
                    )
        for b in range(1, args.source_batches + 1):
            batch_dir = out_root / nf.lower() / f"src_batch_{b:03d}_{nf.lower()}"
            batch_dir.mkdir(parents=True, exist_ok=True)
            ids = {}
            synth, applied = synthesize_from_source(nf, catalog[nf], modes, ids)
            out_path = batch_dir / f"{nf}_src_batch_{b:03d}.log"
            out_path.write_text("\n".join(synth) + "\n", encoding="utf-8")
            meta_id += 1
            meta_rows.append(
                {
                    "anomaly_id": meta_id,
                    "batch": f"src_batch_{b:03d}",
                    "nf": nf.lower(),
                    "source": "source-only",
                    "modes": ",".join(applied),
                    "file": str(out_path),
                    "notes": "Synthesized from v2.7.2 templates",
                }
            )
    meta_json = out_root / "metadata.json"
    meta_csv = out_root / "metadata.csv"
    meta = {
        "generated_at_utc": start_time,
        "batches_config": {
            "clean_batches_per_nf": args.batches,
            "source_only_batches_per_nf": args.source_batches,
            "modes": modes,
            "seed": args.seed,
            "open5gs_src": args.open5gs_src or "",
            "catalog_url": args.catalog_url or "",
        },
        "rows": meta_rows,
    }
    meta_json.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    with open(meta_csv, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(
            fh, fieldnames=["anomaly_id", "batch", "nf", "source", "modes", "file", "notes"]
        )
        w.writeheader()
        w.writerows(meta_rows)
    print(f"[META] Wrote {meta_json} and {meta_csv}")
