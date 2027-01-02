# VisionOps

Detect and track objects from a webcam, uploaded media, or an HLS
stream (RTSP camera via a local MediaMTX gateway), fire a zone rule,
and work the resulting incidents. The model runs in the browser, so
video never leaves the device; only a small snapshot thumbnail is
stored with an event.

![VisionOps live monitor](docs/desktop.png)

Live: https://visionops-one.vercel.app — try the sample without a
camera: https://visionops-one.vercel.app/?sample=1 loads the model
and sample image straight away. Demo account:
`demo@visionops.local` / `demo1234` (shared; hosted data resets when
the server restarts, so do not store anything real in it).

## What works

- COCO-SSD (MobileNet, TensorFlow.js, 80 COCO classes) on webcam,
  uploaded image/video, sample image, or HLS stream URL (hls.js).
  Boxes, class, score. Stream still plays if the model CDN is blocked.
- Greedy IoU tracking: temporary per-camera track IDs, not identities.
- Drag on the video to redraw the zone (saved in the browser).
  Zone rule per class with per-track cooldown → event with snapshot
  thumbnail, incident status workflow, filters/search, summary
  counts, CSV export.
- Local accounts: register/sign in (scrypt hashes, signed HttpOnly
  session cookie, login rate limit). Events belong to the account;
  another account cannot see or patch them. Demo account seeded:
  `demo@visionops.local` / `demo1234`. No email verification or
  password reset. Hosted demo storage is SQLite in `/tmp` and resets
  on cold starts; sessions also reset unless `VISIONOPS_SECRET` is set.
- Measured inference FPS/latency on your device; session class counts.
- Python WSGI API (zero dependencies): `GET /health`,
  `POST /api/auth/register|login|logout`, `GET /api/auth/me`,
  `GET/POST /api/events` (status/class/search filters, pagination),
  `PATCH /api/events/{id}`, `GET /api/summary`. SQLite storage.
- RTSP path: `docker-compose.yml` + `mediamtx.yml` run MediaMTX
  (RTSP in on :8554, HLS out on :8888); paste the HLS URL into the
  UI. See `docs/rtsp.md`. Config-complete but not runtime-verified
  on this VM (no Docker here); HLS playback + UI verified against a
  locally generated HLS stream.
- UI has no Tailwind CDN dependency (inlined CSS), and detector
  scripts load after the UI handlers, so a blocked CDN degrades
  detection instead of breaking the page.

## Run

```bash
python3 app.py          # http://127.0.0.1:8765
python3 -m unittest     # API + metrics tests (9)
node test_tracker.js    # tracker/rule tests
docker compose up mediamtx   # optional RTSP gateway
```

Set `VISIONOPS_SECRET` to keep sessions valid across restarts.
Loading the model downloads weights from Google storage. Camera
access needs localhost or HTTPS.

## Evaluation

`eval/results.md`: 3 fixed COCO images in headless Chromium, CPU
backend. Both cats found (0.96), oven found (0.66), one of two bears
found (0.99); small/edge objects missed at threshold 0.5. Median
latency ~6.7–7.1 s on that CPU backend — a floor, not a real-time
claim. Confidence is a model score, not a calibrated probability.
`eval/metrics.py` computes per-class precision/recall across
thresholds from labelled predictions JSON (class-level matching;
box-IoU matching is the next step toward mAP).

## Not built (honest inventory)

No WebRTC/WHEP low-latency path yet (HLS adds seconds), no email
verification/reset, no billing, webhooks, recording beyond event
thumbnails, edge agent, or face recognition. Accounts are local
SQLite, not a hosted identity provider. The master prompt's
industrial SaaS still needs TLS, a real database, tenant isolation
beyond one workspace per account, and GPU/storage cost decisions
before any production claim. Next smallest steps: run MediaMTX
against a real camera, then WebRTC, then edge inference.

## Licence

MIT. Detector code Apache-2.0 (TensorFlow.js models), hls.js
Apache-2.0; sample image from Wikimedia Commons.
