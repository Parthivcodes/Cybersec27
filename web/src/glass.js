// Bend backdrop pixels toward the inside of the rounded rim. Text is composited above it.
function displacement(width, height, radius, depth) {
  const canvas = document.createElement("canvas");
  const scale = Math.min(1, 360 / Math.max(width, height));
  canvas.width = Math.round(width * scale);
  canvas.height = Math.round(height * scale);
  const ctx = canvas.getContext("2d");
  const pixels = ctx.createImageData(canvas.width, canvas.height);
  // Rounded-box distance field. Refraction peaks just inside the bevel,
  // folding the scenery back on itself while the center stays clear.
  const edgeDistance = (point, size) =>
    point - Math.max(radius, Math.min(size - radius, point));
  for (let y = 0; y < canvas.height; y++) {
    const dy = edgeDistance((y + .5) * height / canvas.height, height);
    for (let x = 0; x < canvas.width; x++) {
      const dx = edgeDistance((x + .5) * width / canvas.width, width);
      const length = Math.hypot(dx, dy);
      const t = Math.min(1, Math.max(0, (radius - length) / depth));
      const bend = 126 * Math.sin(Math.PI * Math.sqrt(t)) ** 2 / (length || 1);
      const i = 4 * (y * canvas.width + x);
      pixels.data[i] = 128 - bend * dx;
      pixels.data[i + 1] = 128 - bend * dy;
      pixels.data[i + 3] = 255;
    }
  }
  ctx.putImageData(pixels, 0, 0);
  return canvas.toDataURL();
}

export function glass() {
  const selector = document.documentElement.classList.contains("home")
    ? ".nav > .pill,.hero .pill,.destinations a,.preview,.slide"
    : ".metrics > div,.gauge,#drop em";
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const pointer = matchMedia("(hover: hover) and (pointer: fine)");
  let active;
  const moving = new Map();
  const filters = new Map();
  const states = new WeakMap();
  let frame = 0;
  let last = 0;

  function animate(now) {
    const dt = Math.min(32, now - last) / 1000;
    last = now;
    for (const [card, state] of moving) {
      let settled = true;
      for (const axis of ["x", "y", "lift"]) {
        const value = state[axis];
        const delta = value.goal - value.current;
        value.speed += (270 * delta - 23 * value.speed) * dt;
        value.current += value.speed * dt;
        if (Math.abs(delta) > .002 || Math.abs(value.speed) > .02) settled = false;
        else value.current = value.goal;
      }
      const x = state.x.current, y = state.y.current, lift = state.lift.current;
      card.style.setProperty("--shine-x", 50 + 50 * x + "%");
      card.style.setProperty("--shine-y", 50 + 50 * y + "%");
      card.style.setProperty("--lift", lift);
      card.style.setProperty("--tilt-x", -y * state.pitch + "deg");
      card.style.setProperty("--tilt-y", x * state.yaw + "deg");
      card.style.setProperty("--glint", 125 + x * 80 + y * 32 + "deg");
      const filter = filters.get(card);
      if (filter && filter.dataset.depth) {
        setBend(filter, lift);
      }
      if (settled) moving.delete(card);
    }
    frame = moving.size ? requestAnimationFrame(animate) : 0;
  }

  function move(card, x, y, lift) {
    const axis = () => ({ goal: 0, speed: 0, current: 0 });
    const state = states.get(card) ?? {
      x: axis(), y: axis(), lift: axis(),
      pitch: Math.min(10, 2250 / card.offsetHeight),
      yaw: Math.min(8, 1600 / card.offsetWidth),
    };
    states.set(card, state);
    state.x.goal = x;
    state.y.goal = y;
    state.lift.goal = lift;
    moving.set(card, state);
    if (!frame) {
      last = performance.now();
      frame = requestAnimationFrame(animate);
    }
  }

  function leave() {
    if (active) move(active, 0, 0, 0);
    active = null;
  }

  function follow(event) {
    if (reduced.matches || !pointer.matches || event.pointerType === "touch") return;
    const card = event.target.closest(selector);
    if (active !== card) leave();
    if (!card) return;
    active = card;
    const rect = card.getBoundingClientRect();
    const norm = (offset, size) => Math.max(-1, Math.min(1, 2 * offset / size - 1));
    move(card, norm(event.clientX - rect.left, rect.width),
      norm(event.clientY - rect.top, rect.height), event.buttons ? -.35 : 1);
  }
  for (const type of ["pointermove", "pointerdown", "pointerup", "pointerover"]) {
    document.addEventListener(type, follow, { passive: true });
  }
  document.addEventListener("pointerout", (event) => {
    if (!event.relatedTarget || (active && !active.contains(event.relatedTarget))) leave();
  });
  window.addEventListener("blur", leave);
  reduced.addEventListener("change", leave);

  if (!CSS.supports("backdrop-filter", "url(#lens)") || !window.ResizeObserver ||
      matchMedia("(prefers-reduced-transparency: reduce)").matches) return;
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.style.cssText = "position:absolute;width:0;height:0;pointer-events:none";
  svg.setAttribute("aria-hidden", "true");
  document.body.append(svg);
  function setBend(filter, lift) {
    const depth = Number(filter.dataset.depth);
    filter.querySelectorAll("feDisplacementMap").forEach((map, index) => {
      map.setAttribute("scale", (depth * (2.45 + lift * 1.35 - index * .18)).toFixed(2));
    });
  }
  let nextId = 0;
  const resize = new ResizeObserver((entries) => {
    for (const { target } of entries) {
      const width = target.offsetWidth, height = target.offsetHeight;
      if (!width || !height) continue;
      const radius = Math.min(parseFloat(getComputedStyle(target).borderTopLeftRadius), width / 2, height / 2);
      const depth = Math.min(radius, height * .34);
      const filter = filters.get(target);
      filter.firstElementChild.setAttribute("href", displacement(width, height, radius, depth));
      filter.dataset.depth = depth;
      setBend(filter, states.get(target)?.lift.current ?? 0);
      target.style.setProperty("--lens", "url(#" + filter.id + ")");
    }
  });
  function observe() {
    for (const card of filters.keys()) {
      if (!card.isConnected) {
        resize.unobserve(card);
        filters.get(card).remove();
        filters.delete(card);
      }
    }
    for (const card of document.querySelectorAll(selector)) {
      if (filters.has(card)) continue;
      const filter = document.createElementNS(ns, "filter");
      filter.id = "lens-" + nextId++;
      // Disperse the three channels by slightly different distances.
      filter.innerHTML = `<feImage width="100%" height="100%" preserveAspectRatio="none" result="rim"/>
        <feDisplacementMap in="SourceGraphic" in2="rim" xChannelSelector="R" yChannelSelector="G"/>
        <feColorMatrix values="1 0 0 0 0  0 0 0 0 0  0 0 0 0 0  0 0 0 1 0" result="red"/>
        <feDisplacementMap in="SourceGraphic" in2="rim" xChannelSelector="R" yChannelSelector="G"/>
        <feColorMatrix values="0 0 0 0 0  0 1 0 0 0  0 0 0 0 0  0 0 0 1 0"/>
        <feBlend in2="red" mode="screen" result="yellow"/>
        <feDisplacementMap in="SourceGraphic" in2="rim" xChannelSelector="R" yChannelSelector="G"/>
        <feColorMatrix values="0 0 0 0 0  0 0 0 0 0  0 0 1 0 0  0 0 0 1 0"/>
        <feBlend in2="yellow" mode="screen"/>`;
      filter.setAttribute("color-interpolation-filters", "sRGB");
      filter.setAttribute("x", "0%");
      filter.setAttribute("y", "0%");
      filter.setAttribute("width", "100%");
      filter.setAttribute("height", "100%");
      svg.append(filter);
      filters.set(card, filter);
      resize.observe(card);
    }
  }
  observe();
  const results = document.querySelector("#results");
  if (results) new MutationObserver(observe).observe(results, { childList: true, subtree: true });
}
