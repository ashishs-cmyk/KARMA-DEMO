"""Evaluate KARMA's heuristic on a labelled local image set (no network calls).

Expected layout:
  dataset/
    real/              # verified, unedited camera images
    ai_full/           # fully AI-generated images
    ai_edited/         # partial edits/inpainting; include post-WhatsApp copies

The score threshold is fixed by --threshold. This script reports results; it
never tunes a threshold or changes the detector automatically.
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path

from analyzer import analyze_image

IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".webp", ".bmp", ".tif", ".tiff", ".gif"}
POSITIVE_DIRS = {"ai", "ai_full", "ai_edited", "edited", "manipulated", "synthetic"}
NEGATIVE_DIRS = {"real", "authentic", "unedited"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset", type=Path, help="Folder containing real/ and ai_full/ or ai_edited/")
    parser.add_argument("--threshold", type=float, default=57.0, help="Fixed indicator threshold (default: 57)")
    parser.add_argument("--json", type=Path, help="Optional output path for per-image results")
    args = parser.parse_args()

    if not args.dataset.is_dir():
        parser.error(f"Dataset folder not found: {args.dataset}")

    records = []
    counts = defaultdict(lambda: {"n": 0, "tp": 0, "tn": 0, "fp": 0, "fn": 0})
    for folder in sorted(p for p in args.dataset.iterdir() if p.is_dir()):
        label_name = folder.name.casefold()
        if label_name in POSITIVE_DIRS:
            label = 1
        elif label_name in NEGATIVE_DIRS:
            label = 0
        else:
            print(f"Skipping unrecognized folder: {folder.name}")
            continue
        for path in sorted(folder.rglob("*")):
            if not path.is_file() or path.suffix.casefold() not in IMAGE_EXTS:
                continue
            try:
                result = analyze_image(path.read_bytes(), path.name)
            except Exception as exc:
                records.append({"file": str(path.relative_to(args.dataset)), "label": label, "error": str(exc)})
                continue
            score = float(result["screening_score"])
            pred = int(score >= args.threshold)
            group = "AI/edited" if label else "real/unedited"
            c = counts[group]
            c["n"] += 1
            c["tp" if label and pred else "fn" if label else "fp" if pred else "tn"] += 1
            records.append({
                "file": str(path.relative_to(args.dataset)),
                "label": "AI_or_edited" if label else "real_unedited",
                "screening_score": score,
                "flagged_for_review": bool(pred),
                "verdict": result["verdict"],
            })

    total = sum(x["n"] for x in counts.values())
    if not total:
        parser.error("No supported images found under the recognized label folders")
    tp = sum(x["tp"] for x in counts.values())
    tn = sum(x["tn"] for x in counts.values())
    fp = sum(x["fp"] for x in counts.values())
    fn = sum(x["fn"] for x in counts.values())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    specificity = tn / (tn + fp) if tn + fp else 0.0

    print("KARMA local heuristic evaluation — screening only, not refund-decision validation")
    print(f"Fixed threshold: {args.threshold:.1f}/100 · total readable images: {total}")
    print(f"Flagged AI/edited: {tp} · Missed AI/edited: {fn} · Flagged real: {fp} · Unflagged real: {tn}")
    print(f"Recall: {recall:.1%} · Specificity: {specificity:.1%} · Precision: {precision:.1%}")
    for group in ("AI/edited", "real/unedited"):
        if group in counts:
            c = counts[group]
            print(f"  {group}: n={c['n']}, flagged={c['tp'] + c['fp']}, missed={c['fn']}, false alarms={c['fp']}")
    if any(counts[g]["n"] < 100 for g in counts):
        print("WARNING: Fewer than 100 examples in a class. This is not enough evidence for operational use.")
    print("Use separate source images for development and holdout evaluation; keep WhatsApp/compressed partial edits in the holdout.")
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps({"threshold": args.threshold, "counts": dict(counts), "metrics": {"recall": recall, "specificity": specificity, "precision": precision}, "records": records}, indent=2))
        print(f"Saved per-image report: {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
