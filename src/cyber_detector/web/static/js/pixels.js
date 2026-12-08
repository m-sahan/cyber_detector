/* Pixel trail: moving the mouse lights up green cells on an invisible grid; each cell
 * fades out in under a second. It stays off the data panels. Purely decorative, so it is skipped for people who
 * prefer reduced motion and on touch screens. The canvas ignores pointer events.
 */
(() => {
  "use strict";
  if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  if (!matchMedia("(pointer: fine)").matches) return;

  const CELL = 10; // grid size in CSS pixels
  const LIFE = 900; // milliseconds a cell stays lit
  const MAX_CELLS = 500;
  const GREEN = "40, 240, 127";

  const canvas = document.createElement("canvas");
  canvas.className = "pixel-layer";
  canvas.setAttribute("aria-hidden", "true");
  document.body.appendChild(canvas);
  const ctx = canvas.getContext("2d");

  const cells = new Map(); // "cx,cy" -> { born, size, head }
  let frame = 0;

  function resize() {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(window.innerWidth * dpr);
    canvas.height = Math.round(window.innerHeight * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  function light(cx, cy, size, head, now) {
    if (cells.size >= MAX_CELLS) cells.delete(cells.keys().next().value);
    cells.set(`${cx},${cy}`, { born: now, size, head });
  }

  function spawn(x, y, now) {
    const cx = Math.floor(x / CELL);
    const cy = Math.floor(y / CELL);
    light(cx, cy, CELL - 2, true, now); // the cell under the cursor
    for (let i = 0; i < 3; i++) {
      // a few scattered neighbours within two cells, smaller so they feel like sparks
      const dx = Math.round((Math.random() - 0.5) * 5);
      const dy = Math.round((Math.random() - 0.5) * 5);
      if (dx || dy) light(cx + dx, cy + dy, 2 + Math.floor(Math.random() * (CELL - 4)), false, now);
    }
  }

  function draw(now) {
    frame = 0;
    ctx.clearRect(0, 0, window.innerWidth, window.innerHeight);
    for (const [key, c] of cells) {
      const age = now - c.born;
      if (age > LIFE) {
        cells.delete(key);
        continue;
      }
      const fade = (1 - age / LIFE) ** 2;
      const [cx, cy] = key.split(",").map(Number);
      const offset = (CELL - c.size) / 2;
      ctx.fillStyle = `rgba(${GREEN}, ${(c.head ? 0.9 : 0.6) * fade})`;
      ctx.fillRect(cx * CELL + offset, cy * CELL + offset, c.size, c.size);
    }
    if (cells.size) frame = requestAnimationFrame(draw);
  }

  window.addEventListener(
    "pointermove",
    (e) => {
      // Keep data panels (tables, feed, timeline) clean: no trail over them.
      if (e.target instanceof Element && e.target.closest(".panel")) return;
      spawn(e.clientX, e.clientY, performance.now());
      if (!frame) frame = requestAnimationFrame(draw);
    },
    { passive: true },
  );
  window.addEventListener("resize", resize);
  resize();
})();
