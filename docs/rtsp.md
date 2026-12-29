# RTSP camera via MediaMTX (local)

Browsers cannot play RTSP. MediaMTX sits in the middle: the camera
speaks RTSP to it, the browser reads HLS from it, VisionOps detects
on the HLS frames. Detection still runs in the browser; the gateway
only re-packages the stream.

## Run the gateway

```bash
docker compose up mediamtx
```

No Docker on this VM yet, so this path is config-complete but not
runtime-verified here. The HLS playback + detection side is verified
against a locally generated HLS stream (see README).

## Feed it

Real camera that supports RTSP push, or pull mode: set
`source: rtsp://user:pass@camera-ip/stream` under `paths.cam1` in a
local copy of `mediamtx.yml` (never commit camera credentials).

No camera handy — publish a test pattern with ffmpeg:

```bash
ffmpeg -re -f lavfi -i testsrc=size=640x480:rate=15 \
  -c:v libx264 -pix_fmt yuv420p -f rtsp rtsp://localhost:8554/cam1
```

## Watch + detect

In VisionOps, paste `http://localhost:8888/cam1/index.m3u8` into
"HLS stream URL" and press Play stream. HLS adds a few seconds of
latency (low-latency variant helps); for sub-second, MediaMTX WebRTC
on :8889 is the next step and needs WHEP wiring in the UI.

## Honest limits

- Local only as configured: no auth, no TLS. Do not expose these
  ports to a network you do not trust.
- One path (`cam1`) is configured; more cameras = more paths, and
  browser-side detection does not scale past a few streams. A real
  deployment moves inference to an edge box/GPU service and keeps
  this UI as the console.
