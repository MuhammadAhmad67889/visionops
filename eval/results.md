# Fixed-image check (2026-12-29)

COCO-SSD (ssdlite_mobilenet_v2 weights, TensorFlow.js) run in headless
Chromium on this VM. Backend reported `cpu` (no GPU), so latency is a
worst-case floor, not a claim about a real laptop/phone with WebGL.
Threshold 0.5, median of 5 runs per image. Model load: 5,244 ms.
Images: three COCO val2017 files, contents checked by eye before running.
They are not committed to this repo.

| Image | Actually in it | Detected ≥0.5 | Median latency |
|---|---|---|---|
| 000000039769 (640×480) | 2 cats, 2 remotes, couch | cat 0.963, cat 0.957 | 7,107 ms |
| 000000037777 (352×230) | kitchen: oven, fridge, oranges, chairs | oven 0.658 | 6,745 ms |
| 000000020247 (640×457) | 2 bears (one partial at edge) | bear 0.988 | 6,665 ms |

Read honestly: large centred objects are found with high scores; small
objects (remotes, oranges), the fridge/chairs, and the partial bear at
the frame edge are missed at this threshold. This is a 3-image sanity
check, not mAP. A real evaluation needs a labelled set from the target
cameras, per-class precision/recall, and latency on named hardware.

## Threshold sweep on the same 3 images (eval/metrics.py)

Class-level matching, truth = objects actually present named above
(cats/remotes, oven/fridge, bears; couch/chairs/oranges excluded
from this quick pass, so treat as illustration of the tool):

- 0.3 and 0.5: cat P/R 1.0/1.0, oven 1.0/1.0, bear 1.0/0.5,
  remote and fridge recall 0.
- 0.7: oven drops out (0.658), recall 0 — threshold choice trades
  exactly this kind of borderline detection.
