// Illustrations only. Each scene uses the same instrument scale, optical effects and clock.
const tau = Math.PI * 2,
  { sin, cos, exp, pow } = Math;
const blue = "#74afff",
  cyan = "#8dffff",
  red = "#ff718d",
  snow = "#eff9ff",
  violet = "#ad99ff";
const modes = [
  "Converging requests",
  "Periodic check-ins",
  "Query entropy",
  "Session fingerprint",
  "Service fan-out",
  "Outbound volume",
  "Passive mirror",
  "Feature window",
  "Decision threshold",
  "Evidence trail",
];
export function illustration(canvas, paused) {
  const ctx = canvas.getContext("2d");
  let mode = 0,
    visible = false,
    clock = 0,
    last = 0,
    start = 0,
    tilt = 0,
    angle = 0,
    drag;
  const line = (fn, color, alpha = 1, width = 1) => {
    ctx.beginPath();
    fn();
    ctx.globalAlpha = alpha;
    ctx.strokeStyle = color;
    ctx.lineWidth = width;
    ctx.stroke();
    ctx.globalAlpha = 1;
  };
  const segment = (x, y, X, Y, c, a = 1, w = 1) =>
    line(
      () => {
        ctx.moveTo(x, y);
        ctx.lineTo(X, Y);
      },
      c,
      a,
      w,
    );
  const ring = (x, y, r, c, a = 1, ratio = 1, from = 0, to = tau, w = 1) =>
    line(() => ctx.ellipse(x, y, r, r * ratio, 0, from, to), c, a, w);
  const label = (text, x, y, c = cyan, size = 10) => {
    ctx.font = size + "px Consolas,monospace";
    ctx.fillStyle = c;
    ctx.textAlign = "center";
    ctx.fillText(text, x, y);
  };
  function dot(x, y, r, c, a = 1) {
    ctx.fillStyle = c;
    ctx.globalAlpha = a;
    ctx.beginPath();
    ctx.arc(x, y, r, 0, tau);
    ctx.fill();
    ctx.globalAlpha = 1;
  }
  function glow(x, y, r, c, a = 1) {
    const g = ctx.createRadialGradient(x, y, 0, x, y, r);
    g.addColorStop(0, c);
    g.addColorStop(0.34, c + "53");
    g.addColorStop(1, c + "00");
    ctx.globalAlpha = a;
    ctx.fillStyle = g;
    ctx.fillRect(x - r, y - r, 2 * r, 2 * r);
    ctx.globalAlpha = 1;
  }
  function hub(x, y, r, c, t) {
    glow(x, y, r * 3.5, c, 0.6);
    for (let i = 0; i < 36; i++) {
      const ph = (i * tau) / 36 + t * 0.2;
      ring(x, y, r * 1.4, c, i % 3 ? 0.35 : 1, 1, ph, ph + 0.095, i % 3 ? 1 : 2);
    }
    ring(x, y, r, c, 0.9);
    ring(x, y, r * 0.78, snow, 0.7, 1, t, t + 4, 2);
    dot(x, y, r * 0.43, c);
    dot(x, y, r * 0.21, snow);
  }
  function strand(fn, u, c, a = 0.5, width = 1) {
    line(
      () => {
        for (let j = 0; j <= 48; j++) ctx.lineTo(...fn(j / 48));
      },
      c,
      a,
      width,
    );
    for (let j = 0; j < 10; j++) {
      const v = u - j * 0.009;
      if (v < 0) break;
      dot(...fn(v), width * (1.5 - j * 0.09), j ? c : snow, 1 - j * 0.1);
    }
    glow(...fn(u), 10, c, 0.72);
  }
  function draw() {
    const w = canvas.clientWidth,
      h = canvas.clientHeight,
      d = Math.min(devicePixelRatio, 2);
    if (!w || !h) return;
    if (canvas.width !== Math.round(w * d) || canvas.height !== Math.round(h * d)) {
      canvas.width = Math.round(w * d);
      canvas.height = Math.round(h * d);
    }
    const t = clock,
      r = Math.min(w / 526, h / 290),
      intro = paused() ? 1 : Math.min(1, (clock - start) * 2.4);
    ctx.setTransform(d, 0, 0, d, 0, 0);
    ctx.clearRect(0, 0, w, h);
    ctx.translate(w / 2, h / 2);
    ctx.scale(r, r);
    ctx.globalCompositeOperation = "lighter";
    glow(0, 0, 237, blue, 0.15);
    for (let i = 0; i < 500; i++) {
      let x = sin(i * 133.7) * 300,
        y = cos(i * 928) * 150;
      dot(x, y, 0.45 + sin(i) * 0.26, blue, 0.4 + 0.32 * sin(i + t));
    }
    for (let j = -11; j <= 11; j++) {
      segment(j * 21, -105, j * 21, 105, blue, 0.067);
      if (Math.abs(j) <= 5) segment(-231, j * 21, 231, j * 21, blue, 0.075);
    }
    label("0" + ((mode % 6) + 1) + "  /  " + modes[mode].toUpperCase(), 0, -119, snow, 11);
    for (const s of [-1, 1])
      for (const v of [-1, 1]) {
        segment(228 * s, 122 * v, 216 * s, 122 * v, blue, 0.85);
        segment(228 * s, 122 * v, 228 * s, 110 * v, blue, 0.85);
      }
    ctx.save();
    ctx.rotate(angle * 0.14);
    ctx.scale(0.82 + 0.18 * intro, 0.7 + 0.3 * intro);
    if (mode === 0 || mode === 4) {
      const flood = mode === 0,
        n = flood ? 44 : 16;
      for (let i = 0; i < n; i++) {
        const a = (i * tau) / n + t * 0.07 + angle,
          y = sin(a) * (85 + sin(i * 71) * 15),
          x = cos(a) * (182 + sin(i * 32) * 38);
        const flow = flood ? 1 - ((t * 0.48 + i * 0.613) % 1) : (t * 0.57 + i * 0.052) % 1;
        const c = flood ? (i % 4 ? blue : red) : i % 3 ? cyan : red;
        strand(
          (u) => [x * u + sin(Math.PI * u) * y * 0.42, y * u - sin(Math.PI * u) * x * 0.19],
          flow,
          c,
          0.37,
          0.87,
        );
        dot(x, y, 2, c);
        ring(x, y, flood ? 4 : 7, c, 0.6);
      }
      hub(0, 0, 23, red, t);
      if (!flood) {
        for (let i = 0; i < 80; i++) {
          const a = t * 1.35 + i * 0.008;
          segment(0, 0, 202 * cos(a), 96 * sin(a), cyan, i * 0.002, 1.8);
        }
      }
    } else if (mode === 1) {
      for (let k = 0; k < 4; k++) {
        const u = (t * 0.55 + k * 0.25) % 1;
        ring(-175, 0, 340 * u, blue, (1 - u) * 0.65, 0.62, -0.58, 0.58, 2);
      }
      for (let j = 0; j < 23; j++)
        line(
          () => {
            for (let i = -180; i <= 180; i += 2) {
              const p = (i + 180) / 360,
                amp = pow(Math.abs(sin(p * 4 * Math.PI)), 20);
              ctx.lineTo(i, (6 + 69 * amp) * sin(p * 31 + j * 0.127 + t * 3));
            }
          },
          j < 12 ? cyan : violet,
          0.36,
        );
      for (let j = 0; j < 4; j++) {
        dot(-135 + j * 90, 86, 2, cyan);
        label("+" + j * 2 + " s", -135 + j * 90, 102);
      }
      hub(-185, 0, 11, blue, t);
      hub(185, 0, 11, red, t);
    } else if (mode === 2 || mode === 3) {
      const dns = mode === 2;
      for (let i = 0; i < 74; i++) {
        const x = i * 5 - 182,
          a = i * 0.145 + t * 1.4 + angle,
          y = sin(a) * 52;
        if (dns) {
          const high = i > 37 && i < 56;
          const amp = (high ? 76 : 22) * (1 + 0.27 * sin(i * 723 + t));
          segment(x, -amp, x, amp, high ? red : blue, 0.46, 2);
          for (let j = -2; j <= 2; j++)
            label(
              "3f7a92bd"[(i * 13 + j + Math.floor(t * 3) + 8) % 8],
              x,
              j * amp * 0.44 + 4,
              high ? red : cyan,
              8,
            );
        } else {
          segment(x, y, x, -y, violet, 0.18);
          dot(x, y, 2 + cos(a) * 1.4, cyan);
          dot(x, -y, 2 - cos(a) * 1.4, blue);
          if (i % 6 === 0) ring(x, 0, 67, blue, 0.45, 0.23);
        }
      }
      const x = sin(t) * 177;
      segment(x, -91, x, 91, snow, 0.8);
      glow(x, 0, 63, cyan, 0.31);
      if (dns) {
        ring(50, 0, 66, red, 0.68);
        glow(50, 0, 80, red, 0.3);
      } else {
        hub(0, 0, 27, violet, t);
        label("TLS", 0, 91, snow, 12);
      }
    } else if (mode === 5 || mode === 6) {
      const mirror = mode === 6;
      for (let i = 0; i < 39; i++) {
        const z = (i / 39) * tau + t * 0.47 + angle;
        const reverse = !mirror && i < 4;
        const fn = (u) => [
          -202 + 404 * u,
          reverse
            ? 76 + 6 * sin(z + u * 7)
            : cos(z + u * 5) * (8 + 42 * pow(Math.abs(u - 0.5) * 2, 1.5)) +
              (mirror && i % 2 && u > 0.5 ? 145 * (u - 0.5) : 0) -
              16,
        ];
        strand(
          fn,
          reverse ? 1 - ((t * 0.22 + i * 0.23) % 1) : (t * 0.36 + i * 0.693) % 1,
          reverse ? cyan : mirror ? blue : i % 4 ? blue : red,
          0.28,
          0.82,
        );
      }
      for (let j = -2; j <= 2; j++) {
        ring(j * 9, -16, 15, cyan, 0.52, 4.9);
        glow(j * 9, -16, 38, blue, 0.13);
      }
      label(mirror ? "COPY →" : "OUT →", 160, 103, snow);
      label(mirror ? "SOURCE" : "← IN", -165, 103, cyan);
    } else if (mode === 7) {
      for (let j = 0; j < 39; j++) {
        const fn = (u) => [
          -204 + 408 * u,
          75 -
            j * 2.5 -
            (22 + sin(j * 0.24 + t) * 13) * sin(u * 12 + j * 0.08 + t) -
            45 * pow(Math.abs(sin(u * 9 + t * 0.4)), 18),
        ];
        strand(fn, (t * 0.19 + j * 0.023) % 1, j % 7 ? blue : cyan, 0.23, 0.78);
      }
      const x = sin(t * 0.73) * 164;
      segment(x, -92, x, 90, snow);
      glow(x, 0, 63, cyan, 0.26);
    } else if (mode === 8) {
      const score = 0.77 + 0.084 * sin(t * 1.5);
      for (let i = 0; i <= 120; i++) {
        const u = i / 120,
          a = tau * (0.415 + u * 0.67);
        segment(
          cos(a) * 86,
          sin(a) * 86 + 11,
          cos(a) * (i % 6 ? 97 : 105),
          sin(a) * (i % 6 ? 97 : 105) + 11,
          u < 0.65 ? cyan : red,
          u < score ? 1 : 0.19,
          2.3,
        );
      }
      glow(0, 0, 95, red, 0.34);
      label(score.toFixed(2), 0, 17, snow, 34);
      label("THRESHOLD  0.65", 0, 47, red, 11);
    } else {
      for (let j = -2; j <= 2; j++) {
        const y = j * 37;
        strand((u) => [-188 + 180 * u, y * (1 - u)], (t * 0.58 + j * 0.122 + 1) % 1, j === 1 ? red : blue);
        ring(-190, y, 7, cyan, 0.85);
        dot(-190, y, 2, snow);
      }
      hub(0, 0, 24, red, t);
      for (let i = 0; i < 3; i++) {
        const y = i * 52 - 52;
        segment(33, 0, 76, y, blue, 0.8);
        dot(76, y, 3, cyan);
        label(["FLOW ID", "SEVERITY", "EVIDENCE"][i], 134, y - 4, snow, 12);
        for (let j = 0; j < 20; j++)
          segment(99 + j * 4, y + 5, 99 + j * 4, y + 9 + 5 * sin(t + j), blue, 0.8, 2);
      }
    }
    ctx.restore();
    ctx.globalCompositeOperation = "source-over";
  }
  function tick(now) {
    if (!visible) return;
    if (!paused() && now - last > 26) {
      clock += Math.min(0.065, (now - last) / 1000);
      last = now;
      angle += (tilt - angle) * 0.1;
      draw();
    }
    requestAnimationFrame(tick);
  }
  new IntersectionObserver(([e]) => {
    if (e.isIntersecting && !visible) {
      visible = true;
      draw();
      requestAnimationFrame(tick);
    } else if (!e.isIntersecting) visible = false;
  }).observe(canvas);
  new ResizeObserver(draw).observe(canvas);
  canvas.onpointerdown = (e) => {
    drag = e.clientX;
    canvas.setPointerCapture(e.pointerId);
  };
  canvas.onpointermove = (e) => {
    if (drag == null) return;
    tilt += (e.clientX - drag) * 0.009;
    drag = e.clientX;
    if (paused()) {
      angle = tilt;
      draw();
    }
  };
  canvas.onlostpointercapture = () => (drag = null);
  canvas.onkeydown = (e) => {
    if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
      e.preventDefault();
      tilt += e.key === "ArrowLeft" ? -0.35 : 0.35;
      angle = tilt;
      draw();
    }
  };
  return (index) => {
    mode = index;
    start = clock;
    tilt = angle = 0;
    draw();
  };
}
