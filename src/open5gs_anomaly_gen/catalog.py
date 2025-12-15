import json, os, re, tarfile, tempfile, shutil
from pathlib import Path
from typing import Dict, List, Optional
import urllib.request

# Default mirror (can be overridden via --catalog-url)
V272_TARBALL_URL = "https://open5gs.org/assets/downloads/open5gs-v2.7.2.tar.gz"

NF_HINTS = {
    "amf": ("src/amf", "amf.log"),
    "smf": ("src/smf", "smf.log"),
    "upf": ("src/upf", "upf.log"),
    "ausf": ("src/ausf", "ausf.log"),
    "udm": ("src/udm", "udm.log"),
    "pcf": ("src/pcf", "pcf.log"),
    "nrf": ("src/nrf", "nrf.log"),
    "bsf": ("src/bsf", "bsf.log"),
    "scp": ("src/scp", "scp.log"),
    "nssf": ("src/nssf", "nssf.log"),
}

LOG_FUNCS = (r"ogs_error", r"ogs_warn", r"ogs_info", r"ogs_debug")

def _download_tarball(url: str, dest: Path):
    dest.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(url) as r, open(dest, "wb") as f:
        shutil.copyfileobj(r, f)

def _extract_tar(tar_path: Path, dst_dir: Path):
    dst_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tar_path, "r:gz") as tf:
        tf.extractall(path=dst_dir)

def _discover_nf_from_path(path: str) -> Optional[str]:
    lower = path.lower()
    for nf, (src_dir, _) in NF_HINTS.items():
        if src_dir in lower:
            return nf
    return None

def _iter_log_templates(root: Path):
    # Find ogs_*("...") format strings
    log_regex = re.compile(r"\b(" + "|".join(LOG_FUNCS) + r')\s*\(\s*"(?:\\.|[^"\\])*"')
    for f in list(root.rglob("src/**/*.c")) + list(root.rglob("src/**/*.h")):
        try:
            txt = f.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        for m in log_regex.finditer(txt):
            head = m.group(0)
            q1 = head.find('"'); q2 = head.rfind('"')
            fmt = head[q1+1:q2]
            nf = _discover_nf_from_path(str(f))
            if not nf:
                continue
            func = None
            for lf in LOG_FUNCS:
                if head.startswith(lf):
                    func = lf.replace("ogs_", "")
                    break
            if func is None:
                continue
            yield {"nf": nf, "level": func, "fmt": fmt, "src": str(f.relative_to(root))}

def _parse_tree_to_catalog(root: Path) -> Dict[str, List[Dict]]:
    cat, seen = {}, {}
    for t in _iter_log_templates(root):
        cat.setdefault(t["nf"], [])
        seen.setdefault(t["nf"], set())
        if t["fmt"] not in seen[t["nf"]]:
            seen[t["nf"]].add(t["fmt"])
            cat[t["nf"]].append({"level": t["level"], "fmt": t["fmt"], "src": t["src"]})
    return cat

def build_catalog(cache_json: Path,
                  open5gs_src: Optional[Path] = None,
                  catalog_url: Optional[str] = None) -> Dict[str, List[Dict]]:
    """
    Build a v2.7.2 catalog.
    Priority:
      1) If open5gs_src (pre-cloned/unpacked source) is given and exists, use it as-is.
      2) Else download tarball from catalog_url (or default), extract, and parse.
    """
    if open5gs_src:
        p = Path(open5gs_src)
        if not p.exists():
            raise FileNotFoundError(f"--open5gs-src not found: {p}")
        # Accept either repo root (with src/*) or a nested open5gs-* folder
        root = p
        if not (root / "src").exists():
            # try to find a child that contains src/
            candidates = [c for c in root.iterdir() if c.is_dir() and (c / "src").exists()]
            if candidates:
                root = candidates[0]
        if not (root / "src").exists():
            raise RuntimeError(f"--open5gs-src must point to a tree containing src/. Got: {p}")
        cat = _parse_tree_to_catalog(root)
        cache_json.parent.mkdir(parents=True, exist_ok=True)
        cache_json.write_text(json.dumps(cat, indent=2), encoding="utf-8")
        return cat

    # Download path
    url = catalog_url or V272_TARBALL_URL
    tmp = Path(tempfile.mkdtemp(prefix="open5gs_v272_"))
    tar_path = tmp / "open5gs-v2.7.2.tar.gz"
    _download_tarball(url, tar_path)
    _extract_tar(tar_path, tmp)
    roots = [p for p in tmp.iterdir() if p.is_dir() and (p / "src").exists()]
    root = roots[0] if roots else tmp
    cat = _parse_tree_to_catalog(root)
    cache_json.parent.mkdir(parents=True, exist_ok=True)
    cache_json.write_text(json.dumps(cat, indent=2), encoding="utf-8")
    shutil.rmtree(tmp, ignore_errors=True)
    return cat

def load_catalog(path: Path) -> Dict[str, List[Dict]]:
    return json.loads(path.read_text(encoding="utf-8"))