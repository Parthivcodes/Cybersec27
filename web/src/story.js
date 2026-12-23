import { animate } from "motion";
export function story(paused) {
  const slides = [
    [
      "Mirror traffic",
      "Read simulated flow metadata in one-second batches. The monitor has no path back to the source.",
    ],
    [
      "Measure patterns",
      "Group connections by source and destination. Measure timing, volume and service diversity.",
    ],
    [
      "Score the signal",
      "Compare the observations with six fitted replay models. A score of 0.65 or more can trigger an alert.",
    ],
    [
      "Inspect evidence",
      "Trace an alert to its device, timestamp and observations. Review the run in local history.",
    ],
  ];
  let current = 0,
    visible = false;
  const $ = (id) => document.getElementById(id),
    graph = $("diagram"),
    ctx = graph.getContext("2d");
  function select(i) {
    current = (i + slides.length) % slides.length;
    $("page-no").textContent = "0" + (current + 1) + " / 04";
    $("stage").innerHTML = "<h3>" + slides[current][0] + "</h3><p>" + slides[current][1] + "</p>";
    if (!paused()) animate($("stage"), { opacity: [0, 1], y: [20, 0] }, { duration: 0.5 });
    draw(0);
  }
  $("prev").onclick = () => select(current - 1);
  $("next").onclick = () => select(current + 1);
  select(0);
  function draw(t) {
    const w = graph.clientWidth,
      h = graph.clientHeight;
    if (!w || !h) return;
    if (graph.width !== w * 2 || graph.height !== h * 2) {
      graph.width = w * 2;
      graph.height = h * 2;
    }
    ctx.setTransform(2, 0, 0, 2, 0, 0);
    ctx.clearRect(0, 0, w, h);
    ctx.translate(w / 2, h / 2);
    ctx.scale(Math.min(w / 450, h / 240), Math.min(w / 450, h / 240));
    const line = (x, y, z, d, color) => {
      ctx.strokeStyle = color;
      ctx.beginPath();
      ctx.moveTo(x, y);
      ctx.lineTo(z, d);
      ctx.stroke();
    };
    for (let x = -200; x <= 200; x += 20)
      for (let y = -100; y <= 100; y += 20) {
        ctx.fillStyle = "#a1ccfa66";
        ctx.fillRect(x, y, 1.2, 1.2);
      }
    if (!current) {
      for (let i = -6; i <= 6; i++) {
        line(-192, i * 14, 0, i * 14, "#8df4ff33");
        line(0, i * 14, 190, i * 3, "#8df4ff66");
        const x = ((t * 0.11 + i * 71 + 700) % 380) - 190;
        ctx.fillStyle = x < 0 ? "#5e8fee" : "#9affff";
        ctx.fillRect(x, i * 14 * (x < 0 ? 1 : 1 - x / 240), 12, 3);
      }
      ctx.fillStyle = "#87deff33";
      ctx.fillRect(-6, -108, 12, 216);
      line(0, -108, 0, 108, "#9fefff");
    } else if (current === 1 || current === 2) {
      for (let i = 0; i < 72; i++) {
        const x = -180 + i * 5,
          y = 13 + 78 * Math.pow(Math.sin(i * 0.14 + t * 0.002), 8) * (0.72 + 0.28 * Math.cos(i + t * 0.004));
        ctx.fillStyle = y > 64 && current === 2 ? "#ff7c94" : "#7ec3ff";
        ctx.fillRect(x, -y, 2, y * 2);
      }
      if (current === 2) {
        line(-195, -64, 195, -64, "#ff8299");
        line(-195, 64, 195, 64, "#ff8299");
      }
    } else {
      for (let i = 0; i < 5; i++) {
        ctx.beginPath();
        ctx.arc(0, 0, 20 + i * 20, 0, Math.PI * 2);
        ctx.strokeStyle = "#82cfff66";
        ctx.stroke();
      }
      line(0, 0, Math.cos(t * 0.001) * 100, Math.sin(t * 0.001) * 100, "#fff");
      ctx.fillStyle = "#ff6384";
      ctx.beginPath();
      ctx.arc(42, -40, 6 + 2 * Math.sin(t * 0.006), 0, Math.PI * 2);
      ctx.fill();
    }
  }
  new IntersectionObserver(([e]) => {
    visible = e.isIntersecting;
    if (visible) draw(0);
  }).observe(graph);
  let last = 0;
  function loop(t) {
    if (visible && !paused() && t - last > 24) {
      draw(t);
      last = t;
    }
    requestAnimationFrame(loop);
  }
  requestAnimationFrame(loop);
}
