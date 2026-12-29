"""Per-class precision/recall from labelled detections.

Input JSON: [{"truth": ["cat", "cat"], "predicted": [{"class": "cat", "score": 0.96}, ...]}, ...]
A prediction counts as a true positive when an unmatched truth item of
the same class exists in that image (class-level matching; box IoU
matching is the next step for a real mAP-style evaluation).
Usage: python3 eval/metrics.py predictions.json [threshold ...]
"""
import json
import sys
from collections import Counter, defaultdict


def evaluate(images, threshold=0.5):
    tp, fp, fn = Counter(), Counter(), Counter()
    for image in images:
        remaining = Counter(image.get("truth", []))
        for pred in sorted(image.get("predicted", []), key=lambda p: -p["score"]):
            if pred["score"] < threshold:
                continue
            cls = pred["class"]
            if remaining[cls] > 0:
                remaining[cls] -= 1
                tp[cls] += 1
            else:
                fp[cls] += 1
        for cls, n in remaining.items():
            fn[cls] += n
    rows = {}
    for cls in sorted(set(tp) | set(fp) | set(fn)):
        precision = tp[cls] / (tp[cls] + fp[cls]) if tp[cls] + fp[cls] else 0.0
        recall = tp[cls] / (tp[cls] + fn[cls]) if tp[cls] + fn[cls] else 0.0
        rows[cls] = {"tp": tp[cls], "fp": fp[cls], "fn": fn[cls],
                     "precision": round(precision, 3), "recall": round(recall, 3)}
    return rows


if __name__ == "__main__":
    with open(sys.argv[1]) as f:
        images = json.load(f)
    for raw in sys.argv[2:] or ["0.3", "0.5", "0.7"]:
        print(f"threshold {raw}: {json.dumps(evaluate(images, float(raw)))}")
