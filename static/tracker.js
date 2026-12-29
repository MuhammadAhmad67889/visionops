// IoU tracker + zone rule. Track IDs are temporary, camera-scoped associations, not identities.
(function (root) {
  function iou(a, b) {
    const x1 = Math.max(a[0], b[0]), y1 = Math.max(a[1], b[1]);
    const x2 = Math.min(a[0] + a[2], b[0] + b[2]), y2 = Math.min(a[1] + a[3], b[1] + b[3]);
    const inter = Math.max(0, x2 - x1) * Math.max(0, y2 - y1);
    const union = a[2] * a[3] + b[2] * b[3] - inter;
    return union <= 0 ? 0 : inter / union;
  }
  function createTracker(maxMissed = 10, minIou = 0.3) {
    let nextId = 1, tracks = [];
    return {
      update(detections) {
        const used = new Set();
        const out = detections.map((d) => {
          let best = null, bestScore = minIou;
          for (const t of tracks) {
            if (used.has(t.id) || t.class !== d.class) continue;
            const s = iou(t.bbox, d.bbox);
            if (s >= bestScore) { bestScore = s; best = t; }
          }
          if (best) { used.add(best.id); best.bbox = d.bbox; best.missed = 0; best.seen++; return { ...d, trackId: best.id }; }
          const t = { id: nextId++, class: d.class, bbox: d.bbox, missed: 0, seen: 1 };
          tracks.push(t); used.add(t.id);
          return { ...d, trackId: t.id };
        });
        tracks = tracks.filter((t) => used.has(t.id) || ++t.missed <= maxMissed);
        return out;
      },
      reset() { tracks = []; nextId = 1; },
    };
  }
  // zone: normalized {x,y,w,h}; detection bbox in pixels of frame w/h. Centre-in-zone test.
  function inZone(det, zone, frameW, frameH) {
    const cx = (det.bbox[0] + det.bbox[2] / 2) / frameW;
    const cy = (det.bbox[1] + det.bbox[3] / 2) / frameH;
    return cx >= zone.x && cx <= zone.x + zone.w && cy >= zone.y && cy <= zone.y + zone.h;
  }
  const api = { iou, createTracker, inZone };
  if (typeof module !== "undefined") module.exports = api;
  root.VisionTracker = api;
})(typeof window !== "undefined" ? window : globalThis);
