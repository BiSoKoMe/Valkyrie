/* ============================================================================
   Valkyrie — first-launch cinematic introduction + boot checklist.
   A calm, confident sequence: a soft particle field, the mark glowing in, a few
   lines of thin typography, then an elegant boot checklist driven by real
   health signals, and a fade into the app. Skippable at any moment. Plays once.
   Everything here is transform/opacity + a rAF canvas, so it holds 60fps.

   Contract:
     ValkyrieIntro.play(runChecks, onComplete)
       • runChecks(containerEl) -> Promise  — app.js fills the container with the
         live boot checks and resolves when they've settled.
       • onComplete()                        — called once, after the fade-out (or
         immediately on Skip).
   ========================================================================== */
(function () {
  "use strict";

  const SCRIPT = [
    { line: "Hi.", hold: 1400, size: "big" },
    { line: "I'm Valkyrie.", hold: 1950, size: "big" },
    { line: "I'll protect your privacy.", hold: 1650, size: "big" },
    { line: "I'll protect your device.", hold: 1650, size: "big" },
  ];

  function particles(canvas) {
    const ctx = canvas.getContext("2d");
    let w, h, dots = [], raf = 0, running = true;
    const DPR = Math.min(window.devicePixelRatio || 1, 2);
    function resize() {
      w = canvas.clientWidth; h = canvas.clientHeight;
      canvas.width = w * DPR; canvas.height = h * DPR;
      ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
    }
    function seed() {
      const n = Math.min(90, Math.floor((w * h) / 16000));
      dots = Array.from({ length: n }, () => ({
        x: Math.random() * w, y: Math.random() * h,
        r: Math.random() * 1.6 + 0.4,
        vx: (Math.random() - 0.5) * 0.16, vy: -(Math.random() * 0.28 + 0.05),
        a: Math.random() * 0.5 + 0.15,
      }));
    }
    function frame() {
      if (!running) return;
      ctx.clearRect(0, 0, w, h);
      const g = ctx.createRadialGradient(w / 2, h / 2, 0, w / 2, h / 2, Math.max(w, h) * 0.6);
      g.addColorStop(0, "rgba(70,100,200,0.10)");
      g.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = g; ctx.fillRect(0, 0, w, h);
      for (const d of dots) {
        d.x += d.vx; d.y += d.vy;
        if (d.y < -4) { d.y = h + 4; d.x = Math.random() * w; }
        if (d.x < -4) d.x = w + 4; if (d.x > w + 4) d.x = -4;
        ctx.beginPath(); ctx.arc(d.x, d.y, d.r, 0, 6.283);
        ctx.fillStyle = "rgba(150,180,255," + d.a + ")";
        ctx.shadowBlur = 8; ctx.shadowColor = "rgba(122,162,255,0.7)";
        ctx.fill();
      }
      ctx.shadowBlur = 0;
      raf = requestAnimationFrame(frame);
    }
    resize(); seed(); frame();
    const onResize = () => { resize(); seed(); };
    window.addEventListener("resize", onResize);
    return () => { running = false; cancelAnimationFrame(raf); window.removeEventListener("resize", onResize); };
  }

  function play(runChecks, onComplete) {
    const root = document.getElementById("intro");
    const mark = document.getElementById("introMark");
    const linesEl = document.getElementById("introLines");
    const checksEl = document.getElementById("introChecks");
    const skip = document.getElementById("introSkip");
    const canvas = document.getElementById("introCanvas");
    if (!root) { onComplete && onComplete(); return; }

    root.hidden = false;
    const stopParticles = particles(canvas);
    const timers = [];
    let finished = false;
    const at = (ms, fn) => timers.push(setTimeout(fn, ms));

    function done() {
      if (finished) return; finished = true;
      timers.forEach((t) => (typeof t === "number" ? clearTimeout(t) : t.clear && t.clear()));
      root.classList.add("out");
      setTimeout(() => {
        stopParticles();
        root.hidden = true; root.classList.remove("out");
        onComplete && onComplete();
      }, 1100);
    }

    skip.addEventListener("click", (e) => { e.stopPropagation(); done(); });
    const onKey = (e) => { if (e.key === "Escape") done(); };
    document.addEventListener("keydown", onKey);
    timers.push({ clear: () => document.removeEventListener("keydown", onKey) });

    // mark glows in first
    at(250, () => mark.classList.add("in"));

    // then the lines, one at a time
    let t = 1400, prev = null;
    SCRIPT.forEach((step) => {
      at(t, () => {
        if (prev) prev.classList.add("out");
        const el = document.createElement("p");
        el.className = "intro__line " + (step.size === "small" ? "small" : "");
        el.innerHTML = step.line;
        linesEl.appendChild(el); void el.offsetWidth; el.classList.add("in");
        prev = el;
        while (linesEl.children.length > 2) linesEl.removeChild(linesEl.firstChild);
      });
      t += step.hold;
    });

    // then the boot checklist, driven by app.js against real health signals
    at(t, () => {
      if (finished) return;
      if (prev) prev.classList.add("out");
      setTimeout(() => { linesEl.innerHTML = ""; }, 700);
      checksEl.hidden = false;
      const p = (runChecks && runChecks(checksEl)) || Promise.resolve();
      Promise.resolve(p).then(() => at(900, done)).catch(() => at(600, done));
    });
  }

  window.ValkyrieIntro = { play };
})();
