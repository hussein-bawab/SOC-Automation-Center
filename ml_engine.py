"""Anomaly detection for SOC Automation Center using Isolation Forest.

An anomaly is not proof of an attack. The 0-100 score is a relative ranking,
not a probability. The model is trained on the Sysmon alerts it is given.
"""

from collections import Counter
from datetime import datetime
import json
import math
import re

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction import DictVectorizer

SEVERITY_VALUES = {"low": 1, "medium": 2, "high": 3, "critical": 4}
# Values whose rarity within the analysed alerts is a useful signal.
RARITY_FIELDS = {
    "rule": "Wazuh rule",
    "image": "program",
    "parent": "parent program",
    "destination": "destination IP",
    "port": "destination port",
}


def _value(row, key, default=None):
    try:
        value = row[key]
    except (KeyError, IndexError, TypeError):
        return default
    return default if value is None else value


def _details(alert):
    try:
        parsed = json.loads(_value(alert, "wazuh_details", "") or "{}")
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _program(path):
    return re.split(r"[\\/]+", str(path or ""))[-1].lower()


def _context(alert):
    details = _details(alert)
    rule = details.get("rule") or {}
    win = (details.get("data") or {}).get("win") or {}
    system = win.get("system") or {}
    event = win.get("eventdata") or {}
    try:
        when = datetime.fromisoformat(
            str(_value(alert, "created_at", "")).replace("Z", "+00:00"))
        hour = when.hour
    except (TypeError, ValueError):
        hour = 12
    return {
        "is_sysmon": "sysmon" in str(system.get("providerName", "")).lower(),
        "severity": str(_value(alert, "severity", "")).lower(),
        "level": float(rule.get("level") or 0),
        "rule": str(rule.get("id") or ""),
        "event_id": str(system.get("eventID") or ""),
        "image": _program(event.get("image")),
        "parent": _program(event.get("parentImage")),
        "destination": str(event.get("destinationIp") or ""),
        "port": str(event.get("destinationPort") or ""),
        "command": str(event.get("commandLine") or ""),
        "hour": hour,
    }


def _features(ctx, counts, total):
    command = ctx["command"].lower()
    features = {
        "severity": SEVERITY_VALUES.get(ctx["severity"], 0),
        "rule_level": ctx["level"],
        "hour_sin": math.sin(2 * math.pi * ctx["hour"] / 24),
        "hour_cos": math.cos(2 * math.pi * ctx["hour"] / 24),
        "command_length": math.log1p(len(command)),
        "encoded_command": int(bool(re.search(r"\s-e(nc|ncodedcommand)?\s", command))),
        "download_command": int(any(t in command for t in (
            "downloadstring", "downloadfile", "invoke-webrequest", "urlcache"))),
        "event_id": ctx["event_id"] or "none",
        "image": ctx["image"] or "none",
    }
    indicators = []
    for field, label in RARITY_FIELDS.items():
        value = ctx[field]
        if not value:
            features[field + "_rarity"] = 0.0
            continue
        seen = counts[field][value]
        features[field + "_rarity"] = -math.log(seen / total)
        if seen / total <= 0.05:
            indicators.append(f"Rare {label}: {value} (seen {seen} of {total})")
    if features["encoded_command"]:
        indicators.append("Encoded PowerShell command")
    if features["download_command"]:
        indicators.append("Command line downloads content")
    if ctx["level"] >= 10:
        indicators.append(f"Wazuh rule level {ctx['level']:g}")
    return features, indicators or ["Combined feature pattern"]


def _evaluate(scored, labels):
    """Compare predictions with L2 verdicts ({alert_id: category})."""
    tp = fp = fn = tn = 0
    for item in scored:
        verdict = labels.get(_value(item["alert"], "alert_id"))
        if verdict == "True Positive":
            tp, fn = tp + item["is_anomaly"], fn + (not item["is_anomaly"])
        elif verdict == "False Positive":
            fp, tn = fp + item["is_anomaly"], tn + (not item["is_anomaly"])

    def percent(part, whole):
        return f"{100 * part / whole:.0f}%" if whole else "No data"

    return {"labelled": tp + fp + fn + tn, "tp": int(tp), "fp": int(fp),
            "fn": int(fn), "tn": int(tn),
            "precision": percent(tp, tp + fp), "recall": percent(tp, tp + fn)}


def analyze_alerts(alert_rows, minimum_training_alerts=20, labels=None):
    pairs = [(alert, _context(alert)) for alert in (alert_rows or [])]
    pairs = [(alert, ctx) for alert, ctx in pairs if ctx["is_sysmon"]]
    total = len(pairs)

    if total < minimum_training_alerts:
        return {
            "ready": False,
            "message": f"At least {minimum_training_alerts} Sysmon alerts are "
                       f"required. Currently available: {total}.",
            "training_count": total, "anomalous_count": 0, "normal_count": 0,
            "scored": [], "evaluation": _evaluate([], {}),
        }

    counts = {f: Counter(ctx[f] for _, ctx in pairs) for f in RARITY_FIELDS}
    rows = [_features(ctx, counts, total) for _, ctx in pairs]
    matrix = DictVectorizer(sparse=False).fit_transform([f for f, _ in rows])

    model = IsolationForest(n_estimators=300, contamination=0.05,
                            random_state=42, n_jobs=-1)
    predictions = model.fit_predict(matrix)
    decisions = model.decision_function(matrix)
    spread = max(float(np.std(decisions)), 0.015)
    middle = float(np.median(decisions))

    scored = []
    for (alert, _), (_, indicators), prediction, decision in zip(
            pairs, rows, predictions, decisions):
        z = float(np.clip((middle - decision) / (1.5 * spread), -12, 12))
        score = int(round(100 / (1 + math.exp(-z))))
        anomaly = bool(prediction == -1)
        band = ("Very unusual" if score >= 80 else "Unusual" if score >= 65
                else "Somewhat unusual" if score >= 40 else "Typical pattern")
        label = "Anomalous" if anomaly else "Normal"
        scored.append({
            "alert": alert, "score": score, "is_anomaly": anomaly,
            "category": label, "prediction": label, "score_band": band,
            "indicators": indicators,
            "wazuh_severity": str(_value(alert, "severity", "Unknown")).title(),
        })

    scored.sort(key=lambda item: item["score"], reverse=True)
    flagged = sum(item["is_anomaly"] for item in scored)
    return {
        "ready": True,
        "message": "Trained on Sysmon alerts only. About 5% are flagged by "
                   "configuration, whether or not an attack happened.",
        "training_count": total, "anomalous_count": flagged,
        "normal_count": total - flagged, "scored": scored,
        "evaluation": _evaluate(scored, labels or {}),
    }
