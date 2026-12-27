#!/usr/bin/env python3
"""Zero-dependency offline calibration & training script for GuardKit's optional
`--features ml-classifier` local behavioral model (`classifier.model_path`).

Reads labeled `--log-json` NDJSON rows (each row having `"label": "benign" | "bot"`
or `"label": 0 | 1`), constructs the exact 16-element `(value, observed_mask)` vector
used by `crates/guardkit-core/src/classifier.rs`, fits an L2-regularized logistic model
with observed-mask weights strictly pinned to 0.0 (so unobserved channels NEVER shift
the risk score), selects the lowest threshold achieving `FPR <= max_fpr` on benign
traffic, and exports a validated JSON model file ready for `classifier.model_path`.

Usage:
  python3 tools/train_classifier.py --logs labeled_prod.ndjson --out model.json --max-fpr 0.01
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

FEATURE_NAMES = [
    "tls_non_browser",
    "ua_automated",
    "missing_accept_lang",
    "missing_sec_fetch",
    "timing_regularity",
    "nav_velocity_ratio",
    "js_automated",
    "js_clock_skew",
]
INPUT_DIM = len(FEATURE_NAMES) * 2


def sigmoid(z: float) -> float:
    if z >= 20.0:
        return 1.0
    if z <= -20.0:
        return 0.0
    return 1.0 / (1.0 + math.exp(-z))


def extract_features(row: dict) -> tuple[list[float], int]:
    """Encode a `--log-json` row into the exact 16-element `(val, observed)` vector
    expected by `guardkit_core::classifier::BehavioralFeatures::to_input_vec()`."""
    sigs = set(row.get("signals") or [])
    unks = set(row.get("unknowns") or [])
    method = str(row.get("method") or "GET").upper()
    verified_session = "session_unverified" not in unks

    slots: list[float | None] = [
        # 0: tls_non_browser (None when TLS unterminated / no JA4)
        None if ("tls_unterminated" in unks or not row.get("ja4")) else (1.0 if ("ja4_mismatch" in sigs or "ja3_mismatch" in sigs) else 0.0),
        # 1: ua_automated
        1.0 if "ua_suspicious" in sigs else 0.0,
        # 2: missing_accept_lang
        1.0 if "missing_accept_language" in sigs else 0.0,
        # 3: missing_sec_fetch (GET only)
        (1.0 if "no_sec_fetch" in sigs else 0.0) if method == "GET" else None,
        # 4: timing_regularity (only when verified session has >=6 timestamps)
        (1.0 if "uniform_jitter" in sigs else 0.0) if (verified_session and "timing_insufficient" not in unks) else None,
        # 5: nav_velocity_ratio (verified session only)
        (1.0 if "nav_velocity_linear" in sigs else 0.0) if verified_session else None,
        # 6: js_automated (only when JS telemetry was actually observed & bound)
        (1.0 if "headless_js" in sigs else 0.0) if (verified_session and "js_unobserved" not in unks) else None,
        # 7: js_clock_skew
        (1.0 if "clock_skew_js" in sigs else 0.0) if (verified_session and "js_unobserved" not in unks) else None,
    ]

    vec = [0.0] * INPUT_DIM
    obs = 0
    for i, val in enumerate(slots):
        if val is not None:
            vec[i * 2] = max(0.0, min(1.0, float(val)))
            vec[i * 2 + 1] = 1.0
            obs += 1
    return vec, obs


def parse_label(raw) -> int | None:
    if isinstance(raw, bool):
        return 1 if raw else 0
    if isinstance(raw, (int, float)) and raw in (0, 1):
        return int(raw)
    if isinstance(raw, str):
        s = raw.strip().lower()
        if s in ("bot", "scraper", "automated", "adversarial", "1", "true"):
            return 1
        if s in ("benign", "human", "allow", "0", "false"):
            return 0
    return None


def train_logistic(
    xs: list[list[float]],
    ys: list[int],
    *,
    lr: float = 0.25,
    l2: float = 0.05,
    epochs: int = 400,
) -> tuple[list[float], float]:
    """Fit L2-regularized logistic regression with odd (observed_mask) weights pinned to 0.0."""
    n = len(xs)
    if n == 0:
        raise ValueError("Cannot train on an empty dataset")
    w = [0.0] * INPUT_DIM
    b = 0.0
    for _ in range(epochs):
        gw = [0.0] * INPUT_DIM
        gb = 0.0
        for x, y in zip(xs, ys):
            z = b + sum(wi * xi for wi, xi in zip(w, x))
            err = sigmoid(z) - float(y)
            gb += err
            for j in range(0, INPUT_DIM, 2):  # train value weights only; mask weights stay 0.0
                gw[j] += err * x[j]
        inv_n = 1.0 / n
        b -= lr * (gb * inv_n)
        for j in range(0, INPUT_DIM, 2):
            w[j] -= lr * (gw[j] * inv_n + l2 * w[j])
    return w, b


def calibrate_threshold(
    xs: list[list[float]],
    ys: list[int],
    weights: list[float],
    bias: float,
    max_fpr: float = 0.01,
) -> dict:
    probs = [sigmoid(bias + sum(wi * xi for wi, xi in zip(weights, x))) for x in xs]
    benign_total = sum(1 for y in ys if y == 0)
    bot_total = sum(1 for y in ys if y == 1)

    best_th = 0.95
    best_tpr = 0.0
    best_fpr = 0.0
    for step in range(50, 99):
        th = round(step / 100.0, 2)
        fp = sum(1 for p, y in zip(probs, ys) if y == 0 and p >= th)
        tp = sum(1 for p, y in zip(probs, ys) if y == 1 and p >= th)
        fpr = (fp / benign_total) if benign_total > 0 else 0.0
        tpr = (tp / bot_total) if bot_total > 0 else 0.0
        if fpr <= max_fpr and (tpr > best_tpr or (tpr == best_tpr and th > best_th)):
            best_th = th
            best_tpr = tpr
            best_fpr = fpr

    return {
        "recommended_threshold": best_th,
        "tpr_pct": round(best_tpr * 100.0, 2) if bot_total > 0 else None,
        "fpr_pct": round(best_fpr * 100.0, 2) if benign_total > 0 else None,
        "benign_samples": benign_total,
        "bot_samples": bot_total,
    }


def load_labeled_ndjson(path: Path, min_observed: int = 3) -> tuple[list[list[float]], list[int], int]:
    xs: list[list[float]] = []
    ys: list[int] = []
    skipped_sparse = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or not s.startswith("{"):
            continue
        row = json.loads(s)
        lbl = parse_label(row.get("label"))
        if lbl is None:
            continue
        vec, obs = extract_features(row)
        if obs < min_observed:
            skipped_sparse += 1
            continue
        xs.append(vec)
        ys.append(lbl)
    return xs, ys, skipped_sparse


def main() -> int:
    ap = argparse.ArgumentParser(description="Train & calibrate GuardKit local behavioral model JSON")
    ap.add_argument("--logs", required=True, help="Path to labeled --log-json NDJSON file")
    ap.add_argument("--out", required=True, help="Output path for BehavioralModel JSON")
    ap.add_argument("--max-fpr", type=float, default=0.01, help="Maximum allowed benign FPR (default: 0.01)")
    ap.add_argument("--min-observed", type=int, default=3, help="Minimum observed features per training row")
    ap.add_argument("--epochs", type=int, default=400)
    ap.add_argument("--l2", type=float, default=0.05)
    args = ap.parse_args()

    xs, ys, skipped = load_labeled_ndjson(Path(args.logs), min_observed=args.min_observed)
    if not xs or len(set(ys)) < 2:
        print("error: need both benign (0) and bot (1) labeled rows with >= min_observed features", file=sys.stderr)
        return 2

    weights, bias = train_logistic(xs, ys, l2=args.l2, epochs=args.epochs)
    cal = calibrate_threshold(xs, ys, weights, bias, max_fpr=args.max_fpr)
    model_obj = {
        "kind": "logistic",
        "weights": [round(v, 6) for v in weights],
        "bias": round(bias, 6),
    }
    Path(args.out).write_text(json.dumps(model_obj, indent=2) + "\n", encoding="utf-8")

    print(f"Saved calibrated logistic model to {args.out}")
    print(f"  samples: benign={cal['benign_samples']}, bot={cal['bot_samples']}, skipped_sparse={skipped}")
    print(f"  calibrated threshold={cal['recommended_threshold']} -> TPR={cal['tpr_pct']}%, FPR={cal['fpr_pct']}% (cap={args.max_fpr*100:.2f}%)")
    print("  learned feature weights:")
    for i, name in enumerate(FEATURE_NAMES):
        print(f"    {name:22s}: {weights[i * 2]:+.4f} (mask_weight={weights[i * 2 + 1]:.1f})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
