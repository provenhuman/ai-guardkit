#!/usr/bin/env python3
"""Zero-dependency offline calibration & training script for GuardKit's optional
`--features ml-classifier` local behavioral model (`classifier.model_path`).

Reads labeled NDJSON rows from either:
  1. `obs.shadow_feature_export_path` (`"schema": "guardkit.features.v1"` with an
     `"observed_features"` dict containing exact `[0.0, 1.0]` values or `null`), OR
  2. `--log-json` NDJSON rows (legacy heuristic extraction when no `"schema"`,
     `"observed_features"`, or `"ml_features"` field is present), OR
  3. explicit `"ml_features"` 8-element list matching `FEATURE_NAMES` order.

Every row must carry an independent outcome `"label"` (`"benign" | "bot"` or `0 | 1`);
the gateway's own `"action"` is NOT an outcome label. Constructs the exact 16-element
`(value, observed_mask)` vector used by `crates/guardkit-core/src/classifier.rs`, fits an
L2-regularized logistic model with observed-mask weights strictly pinned to 0.0 (so
unobserved channels NEVER shift the risk score), calibrates the threshold using the
exact exported `f32` weights with `p >= threshold` semantics, validates on an independent
holdout window, and refuses to export if no threshold satisfies `FPR <= max_fpr`
(`no_feasible_threshold`).

Usage:
  python3 tools/train_classifier.py --logs labeled_train.ndjson --eval-logs labeled_holdout.ndjson --out model.json --max-fpr 0.01
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import struct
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
SHADOW_FEATURE_SCHEMA = "guardkit.features.v1"
EXPECTED_FEATURE_KEYS = frozenset(FEATURE_NAMES)
INPUT_DIM = len(FEATURE_NAMES) * 2
ENFORCED_ACTIONS = {"tarpit", "paywall", "challenge", "trap", "block"}
STATIC_EXTS = (
    ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".webp",
    ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map", ".json",
)


def to_f32(v: float) -> float:
    return struct.unpack("f", struct.pack("f", float(v)))[0]


def quantize_exported_f32(weights: list[float], bias: float) -> tuple[list[float], float]:
    """Match exact JSON round(..., 6) -> Rust `f32` deserialization."""
    qw = [to_f32(round(v, 6)) for v in weights]
    qb = to_f32(round(bias, 6))
    return qw, qb


def sigmoid_f32(z: float) -> float:
    zf = to_f32(z)
    if zf >= 20.0:
        return 1.0
    if zf <= -20.0:
        return 0.0
    return to_f32(1.0 / (1.0 + math.exp(-zf)))


def sigmoid(z: float) -> float:
    if z >= 20.0:
        return 1.0
    if z <= -20.0:
        return 0.0
    return 1.0 / (1.0 + math.exp(-z))


def _is_navigation_candidate(method: str, path: str) -> bool:
    if method != "GET":
        return False
    base = path.split("?", 1)[0].lower()
    if base.startswith("/__ghp/") or base in ("/favicon.ico", "/robots.txt", "/sitemap.xml"):
        return False
    return not any(base.endswith(ext) for ext in STATIC_EXTS)


def _validate_feature_value(name: str, val) -> float | None:
    if val is None:
        return None
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"feature '{name}' must be a finite number in [0.0, 1.0] or null, got {type(val).__name__}")
    f = float(val)
    if not math.isfinite(f) or f < 0.0 or f > 1.0:
        raise ValueError(f"feature '{name}' must be a finite number in [0.0, 1.0], got {val!r}")
    return f


def extract_features(row: dict) -> tuple[list[float], int]:
    """Encode a `guardkit.features.v1` snapshot, explicit `ml_features` list, or `--log-json`
    row into the exact 16-element `(val, observed)` vector expected by
    `guardkit_core::classifier::BehavioralFeatures::to_input_vec()`."""
    has_schema = "schema" in row and row["schema"] is not None
    has_observed = "observed_features" in row
    has_ml = "ml_features" in row and row["ml_features"] is not None

    if (has_observed and has_ml) or (has_schema and has_ml):
        raise ValueError(
            "conflicting feature representations: provide either ('schema' + 'observed_features') "
            "or 'ml_features', not both"
        )

    if has_schema or has_observed:
        schema = row.get("schema")
        if schema != SHADOW_FEATURE_SCHEMA:
            raise ValueError(
                f"unsupported feature export schema {schema!r}; expected {SHADOW_FEATURE_SCHEMA!r}"
            )
        obs_map = row.get("observed_features")
        if not isinstance(obs_map, dict):
            raise ValueError(
                f"{SHADOW_FEATURE_SCHEMA} row must contain an 'observed_features' object"
            )
        actual_keys = set(obs_map.keys())
        if actual_keys != EXPECTED_FEATURE_KEYS:
            missing = sorted(EXPECTED_FEATURE_KEYS - actual_keys)
            extra = sorted(actual_keys - EXPECTED_FEATURE_KEYS)
            raise ValueError(
                f"{SHADOW_FEATURE_SCHEMA} 'observed_features' key mismatch "
                f"(missing={missing}, extra={extra})"
            )
        slots: list[float | None] = [
            _validate_feature_value(name, obs_map[name]) for name in FEATURE_NAMES
        ]
    elif has_ml:
        raw_snap = row.get("ml_features")
        if not isinstance(raw_snap, list) or len(raw_snap) != len(FEATURE_NAMES):
            raise ValueError(
                f"'ml_features' must be a list of length {len(FEATURE_NAMES)}"
            )
        slots = [
            _validate_feature_value(name, val) for name, val in zip(FEATURE_NAMES, raw_snap)
        ]
    else:
        sigs = set(row.get("signals") or [])
        unks = set(row.get("unknowns") or [])
        method = str(row.get("method") or "GET").upper()
        path = str(row.get("path") or "/")
        verified_session = "session_unverified" not in unks
        track_nav = _is_navigation_candidate(method, path)

        js_env_obs = (
            verified_session
            and "js_unobserved" not in unks
            and "js_env_unobserved" not in unks
        )
        js_clock_obs = (
            verified_session
            and "js_unobserved" not in unks
            and "js_clock_unobserved" not in unks
        )

        slots = [
            # 0: tls_non_browser (None when TLS unterminated / no JA4)
            None if ("tls_unterminated" in unks or not row.get("ja4")) else (
                1.0 if ("ja4_mismatch" in sigs or "ja3_mismatch" in sigs) else 0.0
            ),
            # 1: ua_automated
            1.0 if "ua_suspicious" in sigs else 0.0,
            # 2: missing_accept_lang
            1.0 if "missing_accept_language" in sigs else 0.0,
            # 3: missing_sec_fetch (GET only)
            (1.0 if "no_sec_fetch" in sigs else 0.0) if method == "GET" else None,
            # 4: timing_regularity (only when verified session has >=6 timestamps)
            (1.0 if "uniform_jitter" in sigs else 0.0)
            if (verified_session and "timing_insufficient" not in unks)
            else None,
            # 5: nav_velocity_ratio (verified session + GET navigation candidate only, matching core track_nav)
            (1.0 if "nav_velocity_linear" in sigs else 0.0)
            if (verified_session and track_nav)
            else None,
            # 6: js_automated (only when JS env fields were actually observed & bound)
            (1.0 if "headless_js" in sigs else 0.0) if js_env_obs else None,
            # 7: js_clock_skew (only when JS clock/rAF fields were actually observed & bound)
            (1.0 if "clock_skew_js" in sigs else 0.0) if js_clock_obs else None,
        ]

    vec = [0.0] * INPUT_DIM
    obs = 0
    for i, val in enumerate(slots):
        if val is not None:
            vec[i * 2] = val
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


def predict_f32(x: list[float], weights_f32: list[float], bias_f32: float) -> float:
    acc = bias_f32
    for wi, xi in zip(weights_f32, x):
        acc = to_f32(acc + to_f32(wi * to_f32(xi)))
    return sigmoid_f32(acc)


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


def _threshold_tie_stats(
    probs: list[float],
    ys: list[int],
    th_f32: float,
) -> dict:
    """Count exact exported-f32 ties (`p == threshold`) per class and show strict `>` deltas."""
    ties_benign = sum(1 for p, y in zip(probs, ys) if y == 0 and p == th_f32)
    ties_bot = sum(1 for p, y in zip(probs, ys) if y == 1 and p == th_f32)
    fp = sum(1 for p, y in zip(probs, ys) if y == 0 and p >= th_f32)
    tp = sum(1 for p, y in zip(probs, ys) if y == 1 and p >= th_f32)
    return {
        "benign": ties_benign,
        "bot": ties_bot,
        "total": ties_benign + ties_bot,
        "fp_if_strict_gt": fp - ties_benign,
        "tp_if_strict_gt": tp - ties_bot,
    }


def load_logistic_model_json(path: Path) -> tuple[list[float], float]:
    """Load and validate an exported GuardKit logistic model JSON file."""
    obj = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(obj, dict) or obj.get("kind") != "logistic":
        raise ValueError(f"{path}: expected model JSON with kind='logistic'")
    raw_weights = obj.get("weights")
    raw_bias = obj.get("bias")
    if not isinstance(raw_weights, list) or len(raw_weights) != INPUT_DIM:
        raise ValueError(f"{path}: expected weights list of length {INPUT_DIM}")
    weights: list[float] = []
    for idx, val in enumerate(raw_weights):
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)):
            raise ValueError(f"{path}: weights[{idx}] must be a finite number")
        weights.append(float(val))
    if isinstance(raw_bias, bool) or not isinstance(raw_bias, (int, float)) or not math.isfinite(float(raw_bias)):
        raise ValueError(f"{path}: bias must be a finite number")
    return weights, float(raw_bias)


def compare_paired_predictions(
    cand_probs: list[float | None],
    base_probs: list[float | None],
    ys: list[int],
    cand_th_f32: float,
    base_th_f32: float,
) -> dict:
    """Compute exact paired prediction flips between candidate and baseline on identical rows."""
    flags_removed = 0
    flags_added = 0
    detections_lost = 0
    detections_gained = 0
    incomparable_pairs = 0
    comparable_benign = 0
    comparable_bot = 0
    for cp, bp, y in zip(cand_probs, base_probs, ys):
        if cp is None or bp is None:
            incomparable_pairs += 1
            continue
        c_flag = cp >= cand_th_f32
        b_flag = bp >= base_th_f32
        if y == 0:
            comparable_benign += 1
            if b_flag and not c_flag:
                flags_removed += 1
            elif not b_flag and c_flag:
                flags_added += 1
        elif y == 1:
            comparable_bot += 1
            if b_flag and not c_flag:
                detections_lost += 1
            elif not b_flag and c_flag:
                detections_gained += 1
    return {
        "flags_removed": flags_removed,
        "flags_added": flags_added,
        "detections_lost": detections_lost,
        "detections_gained": detections_gained,
        "incomparable_pairs": incomparable_pairs,
        "comparable_benign": comparable_benign,
        "comparable_bot": comparable_bot,
    }


def evaluate_transfer_by_group(
    xs: list[list[float]],
    ys: list[int],
    groups: list[str | None],
    cand_weights: list[float],
    cand_bias: float,
    cand_threshold: float,
    base_weights: list[float] | None = None,
    base_bias: float | None = None,
    base_threshold: float | None = None,
    max_fpr: float = 0.01,
    min_groups: int = 3,
) -> dict:
    """Evaluate per-group transfer metrics and optional paired diffs without pooled-mean auto-selection."""
    cand_qw, cand_qb = quantize_exported_f32(cand_weights, cand_bias)
    cand_th_f32 = to_f32(cand_threshold)
    cand_probs = [predict_f32(x, cand_qw, cand_qb) for x in xs]

    has_baseline = (
        base_weights is not None
        and base_bias is not None
        and base_threshold is not None
    )
    if has_baseline:
        base_qw, base_qb = quantize_exported_f32(base_weights, base_bias)
        base_th_f32 = to_f32(base_threshold)
        base_probs: list[float | None] = [predict_f32(x, base_qw, base_qb) for x in xs]
    else:
        base_th_f32 = None
        base_probs = [None] * len(xs)

    buckets: dict[str, list[int]] = {}
    missing_group_idxs: list[int] = []
    for idx, g in enumerate(groups):
        if g is None or g == "":
            missing_group_idxs.append(idx)
            continue
        buckets.setdefault(g, []).append(idx)
    missing_group_rows = len(missing_group_idxs)

    group_reports: dict[str, dict] = {}
    comparable_groups = 0
    incomparable_groups = 0
    total_incomparable_pairs = missing_group_rows
    fpr_exceeded_groups: list[str] = []
    no_detection_groups: list[str] = []
    paired_regressed_groups: list[str] = []
    regressed_groups: list[str] = []

    for g_name in sorted(buckets):
        idxs = buckets[g_name]
        g_ys = [ys[i] for i in idxs]
        g_cand_probs = [cand_probs[i] for i in idxs]
        benign_total = sum(1 for y in g_ys if y == 0)
        bot_total = sum(1 for y in g_ys if y == 1)
        fp = sum(1 for p, y in zip(g_cand_probs, g_ys) if y == 0 and p >= cand_th_f32)
        tp = sum(1 for p, y in zip(g_cand_probs, g_ys) if y == 1 and p >= cand_th_f32)
        fpr = (fp / benign_total) if benign_total > 0 else None
        tpr = (tp / bot_total) if bot_total > 0 else None
        ties = _threshold_tie_stats(g_cand_probs, g_ys, cand_th_f32)

        if bot_total == 0:
            detection_status = "missing_bot_class"
        elif tp == 0:
            detection_status = "no_detections"
        else:
            detection_status = "ok"
        no_detections = bot_total > 0 and tp == 0
        if no_detections:
            no_detection_groups.append(g_name)

        comparable = benign_total > 0 and bot_total > 0
        if comparable:
            comparable_groups += 1
            incomparable_reason = None
        else:
            incomparable_groups += 1
            if benign_total == 0 and bot_total == 0:
                incomparable_reason = "empty_group"
            elif benign_total == 0:
                incomparable_reason = "missing_benign_class"
            else:
                incomparable_reason = "missing_bot_class"

        fpr_exceeds_cap = (fpr > max_fpr) if fpr is not None else False
        if fpr_exceeds_cap:
            fpr_exceeded_groups.append(g_name)
        paired = None
        if has_baseline and base_th_f32 is not None:
            g_base_probs = [base_probs[i] for i in idxs]
            paired = compare_paired_predictions(
                g_cand_probs, g_base_probs, g_ys, cand_th_f32, base_th_f32
            )
            total_incomparable_pairs += paired["incomparable_pairs"]

        paired_regressed = paired is not None and (
            paired["flags_added"] > paired["flags_removed"]
            or paired["detections_lost"] > paired["detections_gained"]
        )
        if paired_regressed:
            paired_regressed_groups.append(g_name)
        regressed = fpr_exceeds_cap or paired_regressed
        if regressed:
            regressed_groups.append(g_name)

        group_reports[g_name] = {
            "benign_samples": benign_total,
            "bot_samples": bot_total,
            "fp": fp,
            "tp": tp,
            "ml_fpr": fpr,
            "ml_tpr": tpr,
            "ml_fpr_pct": round(fpr * 100.0, 2) if fpr is not None else None,
            "ml_tpr_pct": round(tpr * 100.0, 2) if tpr is not None else None,
            "fpr_exceeds_cap": fpr_exceeds_cap,
            "detection_status": detection_status,
            "no_detections": no_detections,
            "checks": {
                "fpr_cap": "not_checked_no_benign" if benign_total == 0 else ("fail" if fpr_exceeds_cap else "pass"),
                "detection": detection_status,
                "paired_non_regression": (
                    "not_checked_no_baseline"
                    if paired is None
                    else ("fail" if paired_regressed else "pass")
                ),
            },
            "threshold_comparison": ">=",
            "threshold_precision": "exported_f32",
            "threshold_ties": ties,
            "comparable": comparable,
            "incomparable_reason": incomparable_reason,
            "paired_vs_baseline": paired,
            "regressed": regressed,
        }

    u_ys = [ys[i] for i in missing_group_idxs]
    u_cand_probs = [cand_probs[i] for i in missing_group_idxs]
    u_benign = sum(1 for y in u_ys if y == 0)
    u_bot = sum(1 for y in u_ys if y == 1)
    u_fp = sum(1 for p, y in zip(u_cand_probs, u_ys) if y == 0 and p >= cand_th_f32)
    u_tp = sum(1 for p, y in zip(u_cand_probs, u_ys) if y == 1 and p >= cand_th_f32)
    u_fpr = (u_fp / u_benign) if u_benign > 0 else None
    u_tpr = (u_tp / u_bot) if u_bot > 0 else None
    u_fpr_exceeds_cap = (u_fpr > max_fpr) if u_fpr is not None else False
    if u_bot == 0:
        u_detection_status = "missing_bot_class"
    elif u_tp == 0:
        u_detection_status = "no_detections"
    else:
        u_detection_status = "ok"
    u_no_detections = u_bot > 0 and u_tp == 0
    u_paired = None
    if missing_group_idxs and has_baseline and base_th_f32 is not None:
        u_base_probs = [base_probs[i] for i in missing_group_idxs]
        u_paired = compare_paired_predictions(
            u_cand_probs, u_base_probs, u_ys, cand_th_f32, base_th_f32
        )
        total_incomparable_pairs += u_paired["incomparable_pairs"]
    u_paired_regressed = u_paired is not None and (
        u_paired["flags_added"] > 0 or u_paired["detections_lost"] > 0
    )
    u_regressed = u_fpr_exceeds_cap or u_paired_regressed
    ungrouped_report = {
        "row_count": missing_group_rows,
        "benign_samples": u_benign,
        "bot_samples": u_bot,
        "fp": u_fp,
        "tp": u_tp,
        "ml_fpr": u_fpr,
        "ml_tpr": u_tpr,
        "ml_fpr_pct": round(u_fpr * 100.0, 2) if u_fpr is not None else None,
        "ml_tpr_pct": round(u_tpr * 100.0, 2) if u_tpr is not None else None,
        "fpr_exceeds_cap": u_fpr_exceeds_cap,
        "detection_status": u_detection_status,
        "no_detections": u_no_detections,
        "paired_vs_baseline": u_paired,
        "regressed": u_regressed,
    }

    sufficient_groups = comparable_groups >= min_groups
    checks = {
        "group_coverage": "complete" if missing_group_rows == 0 else "incomplete",
        "sufficient_groups": "pass" if sufficient_groups else "insufficient_data",
        "per_group_fpr_cap": "fail" if (fpr_exceeded_groups or u_fpr_exceeds_cap) else "pass",
        "per_group_detection": "no_detections" if (no_detection_groups or u_no_detections) else "ok",
        "paired_non_regression": (
            "not_checked_no_baseline"
            if not has_baseline
            else ("fail" if (paired_regressed_groups or u_paired_regressed) else "pass")
        ),
    }

    if not sufficient_groups:
        transfer_status = "insufficient_data"
    elif regressed_groups:
        transfer_status = "per_group_regression"
    elif u_regressed:
        transfer_status = "ungrouped_regression"
    elif no_detection_groups or u_no_detections:
        transfer_status = "per_group_no_detections"
    elif missing_group_rows > 0:
        transfer_status = "incomplete_group_coverage"
    elif not has_baseline:
        transfer_status = "ok_without_baseline"
    else:
        transfer_status = "ok"

    return {
        "transfer_status": transfer_status,
        "sufficient_groups": sufficient_groups,
        "group_coverage_complete": missing_group_rows == 0,
        "ungrouped_regressed": u_regressed,
        "ungrouped_no_detections": u_no_detections,
        "total_groups": len(group_reports),
        "comparable_groups": comparable_groups,
        "incomparable_groups": incomparable_groups,
        "missing_group_rows": missing_group_rows,
        "incomparable_pairs": total_incomparable_pairs,
        "fpr_exceeded_groups": fpr_exceeded_groups,
        "no_detection_groups": no_detection_groups,
        "paired_regressed_groups": paired_regressed_groups,
        "regressed_groups": regressed_groups,
        "checks": checks,
        "selection_policy": {
            "auto_select_by_pooled_mean": False,
            "require_per_group_non_regression": True,
            "min_independent_groups": min_groups,
        },
        "ungrouped": ungrouped_report,
        "groups": group_reports,
    }


def evaluate_exported_f32(
    xs: list[list[float]],
    ys: list[int],
    weights: list[float],
    bias: float,
    threshold: float,
    actions: list[str | dict | None] | None = None,
) -> dict:
    """Evaluate exact exported f32 weights with `p >= threshold` semantics."""
    qw, qb = quantize_exported_f32(weights, bias)
    th_f32 = to_f32(threshold)
    probs = [predict_f32(x, qw, qb) for x in xs]
    benign_total = sum(1 for y in ys if y == 0)
    bot_total = sum(1 for y in ys if y == 1)
    fp = sum(1 for p, y in zip(probs, ys) if y == 0 and p >= th_f32)
    tp = sum(1 for p, y in zip(probs, ys) if y == 1 and p >= th_f32)
    fpr = (fp / benign_total) if benign_total > 0 else None
    tpr = (tp / bot_total) if bot_total > 0 else None
    threshold_ties = _threshold_tie_stats(probs, ys, th_f32)

    if bot_total == 0:
        holdout_status = "missing_bot_class"
    elif tp == 0:
        holdout_status = "no_detections"
    else:
        holdout_status = "ok"

    benign_enforced = 0
    benign_observed_enforced_action = 0
    benign_observed_legacy_action = 0
    benign_unknown = 0
    if actions is not None and benign_total > 0:
        for a, y in zip(actions, ys):
            if y != 0:
                continue
            if isinstance(a, dict):
                ea = a.get("enforced_action")
                la = a.get("action")
                if isinstance(ea, str) and ea != "":
                    benign_observed_enforced_action += 1
                    if ea in ENFORCED_ACTIONS:
                        benign_enforced += 1
                elif isinstance(la, str) and la != "":
                    benign_observed_legacy_action += 1
                    if la in ENFORCED_ACTIONS:
                        benign_enforced += 1
                else:
                    benign_unknown += 1
            elif isinstance(a, str) and a != "":
                benign_observed_legacy_action += 1
                if a in ENFORCED_ACTIONS:
                    benign_enforced += 1
            else:
                benign_unknown += 1

    benign_observed = benign_observed_enforced_action + benign_observed_legacy_action
    if actions is not None and benign_total > 0:
        enforced_pct = (
            round((benign_enforced / benign_total) * 100.0, 2)
            if benign_unknown == 0
            else None
        )
        enforced_observed_pct = (
            round((benign_enforced / benign_observed) * 100.0, 2)
            if benign_observed > 0
            else None
        )
        enforced_interval_pct = [
            round((benign_enforced / benign_total) * 100.0, 2),
            round(((benign_enforced + benign_unknown) / benign_total) * 100.0, 2),
        ]
    else:
        enforced_pct = None
        enforced_observed_pct = None
        enforced_interval_pct = None

    return {
        "threshold": round(float(threshold), 4),
        "threshold_comparison": ">=",
        "threshold_precision": "exported_f32",
        "threshold_f32": float(th_f32),
        "threshold_ties": threshold_ties,
        "ml_fpr": fpr,
        "ml_tpr": tpr,
        "ml_fpr_pct": round(fpr * 100.0, 2) if fpr is not None else None,
        "ml_tpr_pct": round(tpr * 100.0, 2) if tpr is not None else None,
        "fp": fp,
        "tp": tp,
        "benign_samples": benign_total,
        "bot_samples": bot_total,
        "holdout_status": holdout_status,
        "usable_for_detection": holdout_status == "ok",
        "benign_existing_enforced": benign_enforced if actions is not None else None,
        "benign_existing_observed": benign_observed if actions is not None else None,
        "benign_existing_unknown": benign_unknown if actions is not None else None,
        "benign_existing_observed_enforced_action": (
            benign_observed_enforced_action if actions is not None else None
        ),
        "benign_existing_observed_legacy_action": (
            benign_observed_legacy_action if actions is not None else None
        ),
        "benign_existing_enforced_pct": enforced_pct,
        "benign_existing_enforced_observed_pct": enforced_observed_pct,
        "benign_existing_enforced_interval_pct": enforced_interval_pct,
        "enforced_measures": {
            "total": benign_total if actions is not None else None,
            "observed": benign_observed if actions is not None else None,
            "unknown": benign_unknown if actions is not None else None,
            "observed_enforced_action": (
                benign_observed_enforced_action if actions is not None else None
            ),
            "observed_legacy_action": (
                benign_observed_legacy_action if actions is not None else None
            ),
            "enforced": benign_enforced if actions is not None else None,
            "enforced_pct": enforced_pct,
            "enforced_observed_pct": enforced_observed_pct,
            "enforced_interval_pct": enforced_interval_pct,
        },
    }


def calibrate_threshold(
    xs: list[list[float]],
    ys: list[int],
    weights: list[float],
    bias: float,
    max_fpr: float = 0.01,
) -> dict:
    """Select the threshold on exact exported f32 weights satisfying `FPR <= max_fpr`.
    Returns `feasible: False, status: 'no_feasible_threshold'` when no candidate threshold passes."""
    qw, qb = quantize_exported_f32(weights, bias)
    probs = [predict_f32(x, qw, qb) for x in xs]
    benign_total = sum(1 for y in ys if y == 0)
    bot_total = sum(1 for y in ys if y == 1)

    if benign_total == 0:
        return {
            "feasible": False,
            "status": "no_benign_samples",
            "recommended_threshold": None,
            "threshold_comparison": ">=",
            "threshold_precision": "exported_f32",
            "threshold_f32": None,
            "threshold_ties": None,
            "tpr_pct": None,
            "fpr_pct": None,
            "min_observed_fpr_pct": None,
            "benign_samples": 0,
            "bot_samples": bot_total,
        }

    best_th: float | None = None
    best_tpr = -1.0
    best_fpr = 1.0
    min_fpr = 1.0
    for step in range(50, 99):
        th = round(step / 100.0, 2)
        th_f32 = to_f32(th)
        fp = sum(1 for p, y in zip(probs, ys) if y == 0 and p >= th_f32)
        tp = sum(1 for p, y in zip(probs, ys) if y == 1 and p >= th_f32)
        fpr = fp / benign_total
        tpr = (tp / bot_total) if bot_total > 0 else 0.0
        if (bot_total == 0 or tp > 0) and fpr < min_fpr:
            min_fpr = fpr
        if fpr <= max_fpr and (bot_total == 0 or tp > 0) and (
            best_th is None or tpr > best_tpr or (tpr == best_tpr and th > best_th)
        ):
            best_th = th
            best_tpr = tpr
            best_fpr = fpr

    if best_th is None:
        return {
            "feasible": False,
            "status": "no_feasible_threshold",
            "recommended_threshold": None,
            "threshold_comparison": ">=",
            "threshold_precision": "exported_f32",
            "threshold_f32": None,
            "threshold_ties": None,
            "tpr_pct": None,
            "fpr_pct": None,
            "min_observed_fpr_pct": round(min_fpr * 100.0, 2),
            "benign_samples": benign_total,
            "bot_samples": bot_total,
        }

    best_th_f32 = to_f32(best_th)
    return {
        "feasible": True,
        "status": "ok",
        "recommended_threshold": best_th,
        "threshold_comparison": ">=",
        "threshold_precision": "exported_f32",
        "threshold_f32": float(best_th_f32),
        "threshold_ties": _threshold_tie_stats(probs, ys, best_th_f32),
        "tpr_pct": round(best_tpr * 100.0, 2) if bot_total > 0 else None,
        "fpr_pct": round(best_fpr * 100.0, 2),
        "min_observed_fpr_pct": round(min_fpr * 100.0, 2),
        "benign_samples": benign_total,
        "bot_samples": bot_total,
    }


def load_labeled_ndjson(
    path: Path, min_observed: int = 3
) -> tuple[list[list[float]], list[int], int]:
    xs, ys, _actions, skipped = load_labeled_ndjson_with_actions(path, min_observed=min_observed)
    return xs, ys, skipped


def load_labeled_ndjson_records(
    path: Path,
    min_observed: int = 3,
    group_field: str | None = None,
) -> tuple[
    list[list[float]],
    list[int],
    list[dict[str, str | None]],
    list[str | None],
    int,
]:
    xs: list[list[float]] = []
    ys: list[int] = []
    actions: list[dict[str, str | None]] = []
    groups: list[str | None] = []
    skipped_sparse = 0
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        s = line.strip()
        if not s or not s.startswith("{"):
            continue
        row = json.loads(s)
        lbl = parse_label(row.get("label"))
        if lbl is None:
            continue
        try:
            vec, obs = extract_features(row)
        except ValueError as exc:
            raise ValueError(f"{path}:{line_no}: {exc}") from exc
        if obs < min_observed:
            skipped_sparse += 1
            continue
        xs.append(vec)
        ys.append(lbl)
        enforced_act = row.get("enforced_action")
        legacy_act = row.get("action")
        actions.append({
            "enforced_action": str(enforced_act) if isinstance(enforced_act, str) else None,
            "action": str(legacy_act) if isinstance(legacy_act, str) else None,
        })
        if group_field:
            raw_g = row.get(group_field)
            if isinstance(raw_g, str):
                stripped = raw_g.strip()
                groups.append(stripped if stripped else None)
            elif raw_g is not None and not isinstance(raw_g, (bool, dict, list)):
                stripped = str(raw_g).strip()
                groups.append(stripped if stripped else None)
            else:
                groups.append(None)
        else:
            groups.append(None)
    return xs, ys, actions, groups, skipped_sparse


def load_labeled_ndjson_with_actions(
    path: Path, min_observed: int = 3
) -> tuple[list[list[float]], list[int], list[dict[str, str | None]], int]:
    xs, ys, actions, _groups, skipped_sparse = load_labeled_ndjson_records(
        path, min_observed=min_observed
    )
    return xs, ys, actions, skipped_sparse


def _temporal_split_with_groups(
    xs: list[list[float]],
    ys: list[int],
    actions: list[dict[str, str | None]],
    groups: list[str | None],
    holdout_frac: float,
) -> tuple[
    list[list[float]], list[int],
    list[list[float]], list[int], list[dict[str, str | None]], list[str | None],
]:
    """Chronological split preserving time order within each class (no shuffling)."""
    if holdout_frac <= 0.0 or holdout_frac >= 0.8:
        return xs, ys, [], [], [], []
    benign_idx = [i for i, y in enumerate(ys) if y == 0]
    bot_idx = [i for i, y in enumerate(ys) if y == 1]
    if len(benign_idx) < 4 or len(bot_idx) < 4:
        return xs, ys, [], [], [], []
    b_cut = max(1, int(len(benign_idx) * (1.0 - holdout_frac)))
    a_cut = max(1, int(len(bot_idx) * (1.0 - holdout_frac)))
    eval_set = set(benign_idx[b_cut:] + bot_idx[a_cut:])
    tr_x, tr_y = [], []
    ev_x, ev_y, ev_a, ev_g = [], [], [], []
    for i, (x, y, a, g) in enumerate(zip(xs, ys, actions, groups)):
        if i in eval_set:
            ev_x.append(x)
            ev_y.append(y)
            ev_a.append(a)
            ev_g.append(g)
        else:
            tr_x.append(x)
            tr_y.append(y)
    return tr_x, tr_y, ev_x, ev_y, ev_a, ev_g


def _temporal_split(
    xs: list[list[float]],
    ys: list[int],
    actions: list[dict[str, str | None]],
    holdout_frac: float,
) -> tuple[
    list[list[float]], list[int],
    list[list[float]], list[int], list[dict[str, str | None]],
]:
    tr_x, tr_y, ev_x, ev_y, ev_a, _ev_g = _temporal_split_with_groups(
        xs, ys, actions, [None] * len(xs), holdout_frac
    )
    return tr_x, tr_y, ev_x, ev_y, ev_a


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Train & calibrate GuardKit local behavioral model JSON")
    ap.add_argument(
        "--logs",
        required=True,
        help="Path to labeled guardkit.features.v1 (obs.shadow_feature_export_path) or --log-json NDJSON file (train)",
    )
    ap.add_argument(
        "--eval-logs",
        default=None,
        help="Optional independent labeled holdout NDJSON file (same supported formats)",
    )
    ap.add_argument("--out", required=True, help="Output path for BehavioralModel JSON")
    ap.add_argument(
        "--summary-out",
        default=None,
        help="Optional output path for machine-readable candidate summary JSON (threshold, min_observed_features, model_sha256, metrics)",
    )
    ap.add_argument("--max-fpr", type=float, default=0.01, help="Maximum allowed benign FPR (default: 0.01)")
    ap.add_argument(
        "--min-tpr",
        type=float,
        default=None,
        help="Optional minimum holdout ML TPR gate in [0.0, 1.0]; exits 4 when holdout TPR falls below it or holdout is absent",
    )
    ap.add_argument(
        "--group-field",
        default=None,
        help="Optional NDJSON field name defining predefined environments/tasks for per-group transfer evaluation",
    )
    ap.add_argument(
        "--baseline-model",
        default=None,
        help="Optional baseline logistic model JSON path for exact paired holdout comparison",
    )
    ap.add_argument(
        "--baseline-threshold",
        type=float,
        default=None,
        help="Threshold in [0.0, 1.0] paired with --baseline-model",
    )
    ap.add_argument(
        "--min-groups",
        type=int,
        default=3,
        help="Minimum number of comparable groups required for transfer_status='ok' (default: 3)",
    )
    ap.add_argument("--min-observed", type=int, default=3, help="Minimum observed features per training row")
    ap.add_argument("--holdout-frac", type=float, default=0.25, help="Chronological holdout fraction when --eval-logs is omitted (0 to disable)")
    ap.add_argument("--epochs", type=int, default=400)
    ap.add_argument("--l2", type=float, default=0.05)
    args = ap.parse_args(argv)

    if args.min_tpr is not None and (not math.isfinite(args.min_tpr) or args.min_tpr < 0.0 or args.min_tpr > 1.0):
        print("error: --min-tpr must be a finite number in [0.0, 1.0]", file=sys.stderr)
        return 2
    if args.min_groups < 1:
        print("error: --min-groups must be >= 1", file=sys.stderr)
        return 2
    if (args.baseline_model is None) != (args.baseline_threshold is None):
        print("error: --baseline-model and --baseline-threshold must be provided together", file=sys.stderr)
        return 2
    if args.baseline_threshold is not None and (
        not math.isfinite(args.baseline_threshold)
        or args.baseline_threshold < 0.0
        or args.baseline_threshold > 1.0
    ):
        print("error: --baseline-threshold must be a finite number in [0.0, 1.0]", file=sys.stderr)
        return 2
    base_weights: list[float] | None = None
    base_bias: float | None = None
    if args.baseline_model is not None:
        try:
            base_weights, base_bias = load_logistic_model_json(Path(args.baseline_model))
        except (OSError, ValueError) as exc:
            print(f"error: invalid --baseline-model: {exc}", file=sys.stderr)
            return 2

    try:
        xs, ys, actions, groups, skipped = load_labeled_ndjson_records(
            Path(args.logs), min_observed=args.min_observed, group_field=args.group_field
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not xs or len(set(ys)) < 2:
        print("error: need both benign (0) and bot (1) labeled rows with >= min_observed features", file=sys.stderr)
        return 2

    if args.eval_logs:
        tr_x, tr_y = xs, ys
        try:
            ev_x, ev_y, ev_a, ev_g, ev_skipped = load_labeled_ndjson_records(
                Path(args.eval_logs), min_observed=args.min_observed, group_field=args.group_field
            )
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        ev_benign = sum(1 for y in ev_y if y == 0)
        if not ev_x or ev_benign == 0:
            print(
                f"error: eval_logs_insufficient_benign — explicit --eval-logs produced "
                f"{len(ev_x)} usable rows ({ev_benign} benign, skipped_sparse={ev_skipped}); "
                "need >= 1 benign row after filtering to enforce max_fpr; refusing to export model.",
                file=sys.stderr,
            )
            return 4
    else:
        tr_x, tr_y, ev_x, ev_y, ev_a, ev_g = _temporal_split_with_groups(
            xs, ys, actions, groups, args.holdout_frac
        )
        ev_skipped = 0

    weights, bias = train_logistic(tr_x, tr_y, l2=args.l2, epochs=args.epochs)
    cal = calibrate_threshold(tr_x, tr_y, weights, bias, max_fpr=args.max_fpr)
    if not cal["feasible"]:
        print(
            f"error: {cal['status']} — no threshold in [0.50..0.98] achieved FPR <= {args.max_fpr*100:.2f}% "
            f"(min_observed_fpr={cal['min_observed_fpr_pct']}%, benign={cal['benign_samples']}, bot={cal['bot_samples']}); "
            "refusing to export model.",
            file=sys.stderr,
        )
        return 3

    holdout_report = None
    if ev_x:
        holdout_report = evaluate_exported_f32(
            ev_x, ev_y, weights, bias, cal["recommended_threshold"], actions=ev_a
        )
        # Compare unrounded exact ratio `fp / benign_samples > max_fpr` (never rounded %)
        if holdout_report["benign_samples"] == 0:
            print(
                "error: holdout_no_benign_samples — holdout split has 0 benign samples; refusing to export model.",
                file=sys.stderr,
            )
            return 4
        exact_holdout_fpr = holdout_report["fp"] / holdout_report["benign_samples"]
        if exact_holdout_fpr > args.max_fpr:
            print(
                f"error: holdout_fpr_exceeded — exported f32 model achieved exact holdout ML FPR="
                f"{holdout_report['fp']}/{holdout_report['benign_samples']} ({exact_holdout_fpr*100:.4f}%) > "
                f"cap={args.max_fpr*100:.2f}%; refusing to export model.",
                file=sys.stderr,
            )
            return 4
        if args.min_tpr is not None:
            if holdout_report["bot_samples"] == 0:
                print(
                    "error: holdout_missing_bot_class — --min-tpr requires >= 1 bot sample in holdout; refusing to export model.",
                    file=sys.stderr,
                )
                return 4
            exact_holdout_tpr = holdout_report["tp"] / holdout_report["bot_samples"]
            if exact_holdout_tpr < args.min_tpr:
                print(
                    f"error: holdout_tpr_below_min — exported f32 model achieved exact holdout ML TPR="
                    f"{holdout_report['tp']}/{holdout_report['bot_samples']} ({exact_holdout_tpr*100:.4f}%) < "
                    f"min_tpr={args.min_tpr*100:.2f}%; refusing to export model.",
                    file=sys.stderr,
                )
                return 4
        if base_weights is not None and base_bias is not None and args.baseline_threshold is not None:
            cand_qw, cand_qb = quantize_exported_f32(weights, bias)
            base_qw, base_qb = quantize_exported_f32(base_weights, base_bias)
            cand_probs = [predict_f32(x, cand_qw, cand_qb) for x in ev_x]
            base_probs = [predict_f32(x, base_qw, base_qb) for x in ev_x]
            holdout_report["paired_vs_baseline"] = compare_paired_predictions(
                cand_probs,
                base_probs,
                ev_y,
                to_f32(cal["recommended_threshold"]),
                to_f32(args.baseline_threshold),
            )
    elif args.min_tpr is not None:
        print(
            "error: holdout_missing_for_min_tpr — --min-tpr requires a non-empty holdout split "
            "(provide --eval-logs or enough samples with --holdout-frac > 0); refusing to export model.",
            file=sys.stderr,
        )
        return 4

    transfer_report = None
    if holdout_report is not None and args.group_field:
        transfer_report = evaluate_transfer_by_group(
            ev_x,
            ev_y,
            ev_g,
            weights,
            bias,
            cal["recommended_threshold"],
            base_weights=base_weights,
            base_bias=base_bias,
            base_threshold=args.baseline_threshold,
            max_fpr=args.max_fpr,
            min_groups=args.min_groups,
        )

    if not args.group_field:
        top_transfer_status = "not_requested"
    elif transfer_report is None:
        top_transfer_status = "not_evaluated"
    else:
        top_transfer_status = transfer_report["transfer_status"]

    holdout_paired = holdout_report.get("paired_vs_baseline") if holdout_report is not None else None
    holdout_paired_regressed = bool(
        holdout_paired is not None
        and (
            holdout_paired["flags_added"] > holdout_paired["flags_removed"]
            or holdout_paired["detections_lost"] > holdout_paired["detections_gained"]
        )
    )

    if holdout_report is None:
        holdout_status = None
        usable_for_detection = None
        export_status = "exported_no_holdout"
        candidate_suitability = "unverified_no_holdout"
        auto_promote_allowed = False
        promotion_basis = "none"
    else:
        holdout_status = holdout_report["holdout_status"]
        usable_for_detection = holdout_report["usable_for_detection"]
        if holdout_status != "ok":
            export_status = "exported_with_warning"
            candidate_suitability = holdout_status
            auto_promote_allowed = False
            promotion_basis = "none"
            print(
                f"WARNING: holdout_status={holdout_status} (tp={holdout_report['tp']}, "
                f"bot_samples={holdout_report['bot_samples']}); model exported as non-detection candidate "
                "(pass --min-tpr to fail closed).",
                file=sys.stderr,
            )
        elif transfer_report is not None and transfer_report["transfer_status"] != "ok":
            ts = transfer_report["transfer_status"]
            auto_promote_allowed = False
            if ts == "ok_without_baseline":
                export_status = "exported"
                candidate_suitability = "candidate"
                promotion_basis = "manual_review_no_baseline"
            elif ts == "incomplete_group_coverage":
                export_status = "exported_with_warning"
                candidate_suitability = "incomplete_group_coverage"
                promotion_basis = "manual_review_incomplete_coverage"
                print(
                    f"WARNING: transfer_status={ts} "
                    f"(missing_group_rows={transfer_report['missing_group_rows']}); "
                    "manual review required due to incomplete group coverage.",
                    file=sys.stderr,
                )
            elif ts == "per_group_no_detections":
                export_status = "exported_with_warning"
                candidate_suitability = "per_group_no_detections"
                promotion_basis = "none"
                print(
                    f"WARNING: transfer_status={ts} "
                    f"(no_detection_groups={transfer_report['no_detection_groups']}, "
                    f"ungrouped_no_detections={transfer_report['ungrouped_no_detections']}); "
                    "manual review required; global TPR does not guarantee per-group detection.",
                    file=sys.stderr,
                )
            else:
                export_status = "exported_with_warning"
                promotion_basis = "none"
                if ts == "insufficient_data":
                    candidate_suitability = "insufficient_transfer_data"
                elif ts == "ungrouped_regression":
                    candidate_suitability = "ungrouped_regression"
                else:
                    candidate_suitability = "per_group_regression"
                print(
                    f"WARNING: transfer_status={ts} "
                    f"(comparable_groups={transfer_report['comparable_groups']}, "
                    f"regressed_groups={transfer_report['regressed_groups']}, "
                    f"ungrouped_regressed={transfer_report['ungrouped_regressed']}); "
                    "do not promote by pooled mean.",
                    file=sys.stderr,
                )
        elif transfer_report is None:
            if holdout_paired_regressed:
                export_status = "exported_with_warning"
                auto_promote_allowed = False
                promotion_basis = "none"
                candidate_suitability = "baseline_regression"
                print(
                    "WARNING: holdout paired_vs_baseline regressed without group breakdown; "
                    "do not auto-promote.",
                    file=sys.stderr,
                )
            else:
                export_status = "exported"
                candidate_suitability = "candidate"
                auto_promote_allowed = False
                promotion_basis = "manual_review_transfer_not_requested"
        else:
            export_status = "exported"
            candidate_suitability = "candidate"
            auto_promote_allowed = True
            promotion_basis = "holdout_and_transfer_paired"

    model_obj = {
        "kind": "logistic",
        "weights": [round(v, 6) for v in weights],
        "bias": round(bias, 6),
    }
    model_bytes = (json.dumps(model_obj, indent=2) + "\n").encode("utf-8")
    Path(args.out).write_bytes(model_bytes)
    model_sha256 = hashlib.sha256(model_bytes).hexdigest()

    if args.summary_out:
        train_summary = dict(cal)
        train_summary["skipped_sparse"] = skipped
        holdout_summary = None
        if holdout_report is not None:
            holdout_summary = dict(holdout_report)
            holdout_summary["skipped_sparse"] = ev_skipped
        summary_obj = {
            "schema": "guardkit.classifier_candidate.v1",
            "model_kind": "logistic",
            "model_path": str(args.out),
            "model_sha256": model_sha256,
            "recommended_threshold": cal["recommended_threshold"],
            "threshold_comparison": ">=",
            "threshold_precision": "exported_f32",
            "min_observed_features": args.min_observed,
            "max_fpr": args.max_fpr,
            "min_tpr": args.min_tpr,
            "export_status": export_status,
            "holdout_status": holdout_status,
            "usable_for_detection": usable_for_detection,
            "candidate_suitability": candidate_suitability,
            "auto_promote_allowed": auto_promote_allowed,
            "manual_review_required": not auto_promote_allowed,
            "promotion_basis": promotion_basis,
            "transfer_status": top_transfer_status,
            "classifier_config_snippet": {
                "enabled": True,
                "model_path": str(args.out),
                "threshold": cal["recommended_threshold"],
                "min_observed_features": args.min_observed,
            },
            "train": train_summary,
            "holdout": holdout_summary,
            "transfer": transfer_report,
        }
        Path(args.summary_out).write_text(json.dumps(summary_obj, indent=2) + "\n", encoding="utf-8")

    print(f"Saved calibrated logistic model to {args.out} (sha256={model_sha256})")
    print(f"  train samples: benign={cal['benign_samples']}, bot={cal['bot_samples']}, skipped_sparse={skipped}")
    print(
        f"  calibrated threshold={cal['recommended_threshold']} (exported f32, >=) -> "
        f"train ML TPR={cal['tpr_pct']}%, ML FPR={cal['fpr_pct']}% (cap={args.max_fpr*100:.2f}%)"
    )
    print(
        f"  pair in guard.json: classifier.model_path={args.out}, "
        f"classifier.threshold={cal['recommended_threshold']}, "
        f"classifier.min_observed_features={args.min_observed}"
    )
    if args.summary_out:
        print(f"  saved candidate summary to {args.summary_out}")
    if holdout_report is not None:
        print(
            f"  holdout samples: benign={holdout_report['benign_samples']}, bot={holdout_report['bot_samples']}, skipped_sparse={ev_skipped}"
        )
        if holdout_report["benign_existing_enforced_pct"] is not None:
            extra = f", benign_existing_enforced={holdout_report['benign_existing_enforced_pct']}%"
        elif holdout_report["benign_existing_enforced_interval_pct"] is not None:
            lo, hi = holdout_report["benign_existing_enforced_interval_pct"]
            extra = (
                f", benign_existing_enforced=unknown "
                f"(observed={holdout_report['benign_existing_observed']}/{holdout_report['benign_samples']}, "
                f"unknown={holdout_report['benign_existing_unknown']}, interval=[{lo}%, {hi}%])"
            )
        else:
            extra = ""
        print(
            f"  holdout (exported f32, >=): status={holdout_status}, ML TPR={holdout_report['ml_tpr_pct']}%, "
            f"ML FPR={holdout_report['ml_fpr_pct']}%{extra}"
        )
    print("  learned feature weights:")
    for i, name in enumerate(FEATURE_NAMES):
        print(f"    {name:22s}: {weights[i * 2]:+.4f} (mask_weight={weights[i * 2 + 1]:.1f})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
