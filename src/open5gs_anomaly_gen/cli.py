import argparse

from .generate import run


def main():
    ap = argparse.ArgumentParser(
        description="Generate anomalous Open5GS v2.7.2 logs (per-NF)."
    )
    ap.add_argument(
        "--clean-root", required=False, default="", help="Root folder with clean logs (optional)."
    )
    ap.add_argument(
        "--out-root", default="./anomalous_logs", help="Output root for anomalous logs."
    )
    ap.add_argument("--catalog", help="Path to template catalog JSON.")
    ap.add_argument(
        "--build-catalog", action="store_true", help="Build catalog from sources now."
    )
    ap.add_argument(
        "--batches", type=int, default=8, help="How many clean-driven batches per NF."
    )
    ap.add_argument(
        "--source-batches", type=int, default=8, help="How many source-only batches per NF."
    )
    ap.add_argument(
        "--modes",
        help="Comma-separated modes. Use --all to enable a large curated set.",
    )
    ap.add_argument("--all", action="store_true", help="Enable many anomaly families at once.")
    ap.add_argument(
        "--source-only",
        action="store_true",
        help="Skip clean logs and synthesize from source templates only.",
    )
    ap.add_argument("--seed", type=int, default=1337)
    # NEW: supply a local repo/tree and/or alternate tarball URL
    ap.add_argument(
        "--open5gs-src", help="Path to a pre-cloned/unpacked Open5GS v2.7.2 tree (contains src/)."
    )
    ap.add_argument("--catalog-url", help="Override tarball URL if download is needed.")

    # ------------------------------------------------------------------
    # Interleaving mode flags
    # ------------------------------------------------------------------
    ap.add_argument("--interleave", action="store_true", help="Enable sparse interleaving mode")
    ap.add_argument(
        "--interleave-profile",
        default="light",
        help="Interleaving profile: light, medium or heavy",
    )
    ap.add_argument("--per-file-anomaly-line-budget-min", type=int)
    ap.add_argument("--per-file-anomaly-line-budget-max", type=int)
    ap.add_argument("--anomaly-types-per-line-min", type=int)
    ap.add_argument("--anomaly-types-per-line-max", type=int)
    ap.add_argument("--anomalous-file-rate", type=float)
    ap.add_argument("--zero-anomaly-file-rate", type=float)
    ap.add_argument("--mutate-in-place-limit", type=int)
    ap.add_argument(
        "--interleave-source-only",
        action="store_true",
        help="Also generate source-only interleaved batches",
    )
    ap.add_argument(
        "--interleave-dry-run",
        action="store_true",
        help="Print interleaving plan for first file and exit",
    )
    ap.add_argument(
        "--verify-interleaved",
        action="store_true",
        help="Verify an existing interleaved folder and exit",
    )
    ap.add_argument(
        "--learn-phases",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Enable phase mining (default true)",
    )
    ap.add_argument(
        "--rebuild-phases",
        action="store_true",
        help="Force rebuilding learned phase models",
    )

    args = ap.parse_args()
    run(args)


if __name__ == "__main__":
    main()

