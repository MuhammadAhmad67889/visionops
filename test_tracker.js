const assert = require("node:assert");
const { iou, createTracker, inZone } = require("./static/tracker.js");

assert.strictEqual(iou([0, 0, 10, 10], [0, 0, 10, 10]), 1);
assert.strictEqual(iou([0, 0, 10, 10], [20, 20, 10, 10]), 0);

const tracker = createTracker();
let out = tracker.update([{ class: "person", score: .9, bbox: [0, 0, 50, 100] },
                          { class: "car", score: .8, bbox: [200, 0, 80, 60] }]);
assert.deepStrictEqual(out.map(d => d.trackId), [1, 2]);
// Same person moved slightly keeps the ID; a far person gets a new one.
out = tracker.update([{ class: "person", score: .9, bbox: [5, 2, 50, 100] },
                      { class: "person", score: .7, bbox: [400, 0, 50, 100] }]);
assert.deepStrictEqual(out.map(d => d.trackId), [1, 3]);

const zone = { x: .3, y: .25, w: .4, h: .5 };
assert.ok(inZone({ bbox: [450, 200, 100, 200] }, zone, 1000, 1000));
assert.ok(!inZone({ bbox: [0, 0, 50, 50] }, zone, 1000, 1000));
console.log("tracker tests passed");
