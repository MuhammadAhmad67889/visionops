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
- Workspaces with roles (owner/admin/operator/viewer, enforced
  server-side), member invites, cameras (webcam/HLS/upload/sample),
  saved zone rules with cooldowns, signed webhooks
  (`X-VisionOps-Signature: sha256=HMAC(body)`, private/loopback URLs
  blocked, delivery log), API keys (`X-API-Key`, operator role,
  shown once, revocable), browser clip recording (10 s or auto-clip
  on event; downloaded locally, only metadata stored), workspace
  analytics (daily/class/camera/status, avg confidence, resolved
  rate), audit log, CSV/JSON export, retention settings + prune.
- Accounts: register/sign in (scrypt hashes, signed HttpOnly session
  cookie, login rate limit), change password, and a password-reset
  token flow. No email provider is configured: reset/invite tokens
  are shown only in local mode, never on the hosted demo. Demo
  account: `demo@visionops.local` / `demo1234`. Hosted demo storage
  is SQLite in `/tmp` and resets on cold starts; sessions also reset
  unless `VISIONOPS_SECRET` is set.
- Billing is honestly paused: free plan limits (3 cameras, 5 rules,
  2 webhooks, 5 members, 3 API keys) are enforced by the API, paid
  plans are planned-not-buyable, and checkout takes no payment.
- Measured inference FPS/latency on your device; session class counts.
- Python WSGI API (zero dependencies): auth + reset, workspaces,
  members/invites, cameras, rules, webhooks (+test), API keys, clips,
  events (filters, pagination, status workflow), summary, analytics,
  audit, billing, settings/prune, CSV/JSON export. Workspace chosen
  with `X-Workspace` header; API keys with `X-API-Key`. SQLite.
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
python3 -m unittest     # API + SaaS + metrics tests (15)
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
provider (reset/invite links cannot be emailed on the hosted demo),
billing paused with no payment provider, clips are browser downloads
rather than cloud recording, no edge agent, and no face recognition
(track IDs are temporary, never identities). Storage is SQLite, not
a hosted database. A production claim still needs a real database,
email provider, TLS domain, and GPU/storage cost decisions. Next
smallest steps: run MediaMTX against a real camera, then WebRTC,
then edge inference.

## Licence

MIT. Detector code Apache-2.0 (TensorFlow.js models), hls.js
Apache-2.0; sample image from Wikimedia Commons.
