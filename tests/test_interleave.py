import json
import argparse
import random
from pathlib import Path
import sys

sys.path.append(str(Path(__file__).resolve().parents[1] / "src"))

from open5gs_anomaly_gen import generate as gen
from open5gs_anomaly_gen import interleave as IL
from open5gs_anomaly_gen import anomalies as A


def make_catalog(tmpdir: Path) -> Path:
    data = {
        "amf": [
            {"fmt": "Auth ok imsi=%s", "level": "info", "src": "amf/amf.c:1"},
            {"fmt": "Reg done imsi=%s", "level": "info", "src": "amf/amf.c:2"},
        ]
    }
    p = tmpdir / "cat.json"
    p.write_text(json.dumps(data))
    return p


def test_phase_segmenter_and_transform():
    lines = [
        "01/01 00:00:00.000: [amf] INFO: Registration Request",
        "01/01 00:00:00.100: [amf] INFO: Authentication",
        "01/01 00:00:00.200: [amf] INFO: Security mode",
    ]
    phases = IL.segment_phases(lines, "amf")
    assert phases[0] == "Registration Request"
    assert phases[1] == "Authentication"
    assert phases[2] == "Security mode"
    new, name = IL.MICRO_TRANSFORMS["timestamp_skew"](lines[0], {})
    assert name == "timestamp_skew" and new != lines[0]


def test_interleave_dry_run(tmp_path, capsys):
    catalog = make_catalog(tmp_path)
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    clean_log = clean_dir / "amf_example.log"
    clean_log.write_text(
        "01/01 00:00:00.000: [amf] INFO: Registration Request\n"
        "01/01 00:00:00.100: [amf] INFO: Authentication\n"
    )
    out_root = tmp_path / "out"
    args = argparse.Namespace(
        clean_root=str(clean_dir),
        out_root=str(out_root),
        catalog=str(catalog),
        build_catalog=False,
        batches=1,
        source_batches=1,
        modes="",
        all=False,
        source_only=False,
        seed=1,
        open5gs_src="",
        catalog_url="",
        interleave=True,
        interleave_profile="light",
        per_file_anomaly_line_budget_min=None,
        per_file_anomaly_line_budget_max=None,
        anomaly_types_per_line_min=None,
        anomaly_types_per_line_max=None,
        anomalous_file_rate=None,
        zero_anomaly_file_rate=None,
        mutate_in_place_limit=None,
        interleave_source_only=False,
        interleave_dry_run=True,
        verify_interleaved=False,
    )
    gen.run(args)
    out = capsys.readouterr().out
    assert out.strip()


def test_verify_empty_folder(tmp_path, capsys):
    catalog = make_catalog(tmp_path)
    empty = tmp_path / "empty"
    empty.mkdir()
    args = argparse.Namespace(
        clean_root="",
        out_root=str(empty),
        catalog=str(catalog),
        build_catalog=False,
        batches=1,
        source_batches=1,
        modes="",
        all=False,
        source_only=False,
        seed=1,
        open5gs_src="",
        catalog_url="",
        interleave=False,
        interleave_profile="light",
        per_file_anomaly_line_budget_min=1,
        per_file_anomaly_line_budget_max=1,
        anomaly_types_per_line_min=None,
        anomaly_types_per_line_max=None,
        anomalous_file_rate=1.0,
        zero_anomaly_file_rate=0.0,
        mutate_in_place_limit=None,
        interleave_source_only=False,
        interleave_dry_run=False,
        verify_interleaved=True,
    )
    gen.run(args)
    out = capsys.readouterr().out
    assert "no files to verify" in out


def test_phase_mining_output(tmp_path):
    catalog = make_catalog(tmp_path)
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    lines = [
        "01/01 00:00:00.000: [amf] INFO: Registration Request",
        "01/01 00:00:00.100: [amf] INFO: Authentication Request",
        "01/01 00:00:00.200: [amf] INFO: Security mode command",
        "01/01 00:00:00.300: [amf] INFO: InitialContextSetupRequest",
        "01/01 00:00:00.400: [amf] INFO: UEContextRelease",
    ]
    (clean_dir / "amf.log").write_text("\n".join(lines))
    out_root = tmp_path / "out"
    args = argparse.Namespace(
        clean_root=str(clean_dir),
        out_root=str(out_root),
        catalog=str(catalog),
        build_catalog=False,
        batches=1,
        source_batches=0,
        modes="",
        all=False,
        source_only=False,
        seed=1,
        open5gs_src="",
        catalog_url="",
        interleave=False,
        interleave_profile="light",
        per_file_anomaly_line_budget_min=None,
        per_file_anomaly_line_budget_max=None,
        anomaly_types_per_line_min=None,
        anomaly_types_per_line_max=None,
        anomalous_file_rate=1.0,
        zero_anomaly_file_rate=0.0,
        mutate_in_place_limit=None,
        interleave_source_only=False,
        interleave_dry_run=False,
        verify_interleaved=False,
        learn_phases=True,
        rebuild_phases=True,
    )
    gen.run(args)
    model_path = out_root / "amf_learned_phases.json"
    assert model_path.exists()
    model = json.loads(model_path.read_text())
    tokens = {tok for ph in model["phases"] for tok in ph.get("tokens", [])}
    assert "initialcontextsetuprequest" in tokens
    assert "uecontextrelease" in tokens


def test_interleave_generate_and_verify(tmp_path, capsys):
    catalog = make_catalog(tmp_path)
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "amf.log").write_text(
        "01/01 00:00:00.000: [amf] INFO: Registration Request IMSI-12345\n"
        "01/01 00:00:00.100: [amf] INFO: Authentication TEID=1\n"
        "01/01 00:00:00.200: [amf] INFO: Security mode\n"
    )
    out_root = tmp_path / "out"
    args = argparse.Namespace(
        clean_root=str(clean_dir),
        out_root=str(out_root),
        catalog=str(catalog),
        build_catalog=False,
        batches=1,
        source_batches=0,
        modes="",
        all=False,
        source_only=False,
        seed=2,
        open5gs_src="",
        catalog_url="",
        interleave=True,
        interleave_profile="light",
        per_file_anomaly_line_budget_min=1,
        per_file_anomaly_line_budget_max=1,
        anomaly_types_per_line_min=None,
        anomaly_types_per_line_max=None,
        anomalous_file_rate=1.0,
        zero_anomaly_file_rate=0.0,
        mutate_in_place_limit=None,
        interleave_source_only=False,
        interleave_dry_run=False,
        verify_interleaved=False,
    )
    gen.run(args)
    meta_path = out_root / "metadata.json"
    assert meta_path.exists()
    meta = json.loads(meta_path.read_text())
    found = False
    for row in meta["rows"]:
        if row.get("lines"):
            assert row["lines"][0]["phase_pattern"]
            assert row["lines"][0]["extracted_context"].get("imsi") == "12345"
            found = True
            break
    assert found
    # now verify
    args.verify_interleaved = True
    args.interleave = False
    gen.run(args)
    out = capsys.readouterr().out
    assert "no issues" in out or "metadata.json" in out


def test_phase_miner_tagger_tokens(tmp_path):
    catalog = make_catalog(tmp_path)
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "amf.log").write_text(
        "01/01 00:00:00.000: [amf] INFO: InitialContextSetupRequest IMSI-1\n"
        "01/01 00:00:00.100: [amf] INFO: UEContextRelease TEID=2\n"
        "01/01 00:00:00.200: [amf] INFO: Registration Request\n"
        "01/01 00:00:00.300: [amf] INFO: Authentication\n"
        "01/01 00:00:00.400: [amf] INFO: Security mode\n"
    )
    out_root = tmp_path / "out"
    args = argparse.Namespace(
        clean_root=str(clean_dir),
        out_root=str(out_root),
        catalog=str(catalog),
        build_catalog=False,
        batches=1,
        source_batches=0,
        modes="",
        all=False,
        source_only=False,
        seed=1,
        open5gs_src="",
        catalog_url="",
        interleave=False,
        interleave_profile="light",
        per_file_anomaly_line_budget_min=None,
        per_file_anomaly_line_budget_max=None,
        anomaly_types_per_line_min=None,
        anomaly_types_per_line_max=None,
        anomalous_file_rate=1.0,
        zero_anomaly_file_rate=0.0,
        mutate_in_place_limit=None,
        interleave_source_only=False,
        interleave_dry_run=False,
        verify_interleaved=False,
        learn_phases=True,
        rebuild_phases=True,
    )
    gen.run(args)
    model = json.loads((out_root / "amf_learned_phases.json").read_text())
    toks = {tok for ph in model["phases"] for tok in ph.get("tokens", [])}
    assert "initialcontextsetuprequest" in toks
    assert "uecontextrelease" in toks


def test_capture_prefix_preserves_colors():
    line = "\x1b[32m07/10 01:48:45.456\x1b[0m: [\x1b[33msbi\x1b[0m] \x1b[1;32mINFO\x1b[0m: msg"
    prefix = A.capture_prefix(line)
    assert prefix == line[: line.find("msg")]


def test_inserted_after_line_numbers_adjust():
    lines = [
        f"\x1b[32m01/01 00:00:00.{i:03d}\x1b[0m: [\x1b[33mamf\x1b[0m] \x1b[1;32mINFO\x1b[0m: line{i}\n"
        for i in range(5)
    ]
    profile = IL.InterleaveProfile(2, 2, 1, 1, anomalous_file_rate=1.0, zero_anomaly_file_rate=0.0, mutate_in_place_limit=0, name="test")
    catalog_nf = [{"fmt": "test %s", "level": "info", "src": "amf/amf.c:0"}]
    ids = {}
    rnd = random.Random(0)
    out, meta = IL.interleave_lines(lines, "amf", catalog_nf, profile, ids, rnd)
    j = 0
    insert_positions = []
    for i, ln in enumerate(out):
        if j < len(lines) and ln == lines[j]:
            j += 1
        else:
            insert_positions.append(i)
    meta_positions = [m["inserted_after_line_number"] for m in meta["lines"]]
    assert sorted(insert_positions) == sorted(meta_positions)
    anomaly_positions = [m["anomaly_line_number"] for m in meta["lines"]]
    assert sorted([pos + 1 for pos in insert_positions]) == sorted(anomaly_positions)
