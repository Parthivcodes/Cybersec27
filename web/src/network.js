import * as T from "three";
const tau = 2 * Math.PI;
export function createNetwork(coordinates, names, visible = () => true) {
  const renderer = new T.WebGLRenderer({ alpha: true, antialias: true });
  const scene = new T.Scene(),
    camera = new T.PerspectiveCamera(26, 1, 0.1, 100),
    root = new T.Group();
  scene.add(root);
  const steel = new T.MeshStandardMaterial({ color: 0x688dbb, metalness: 0.6, roughness: 0.33 });
  const dark = new T.MeshStandardMaterial({ color: 0x132741, metalness: 0.4, roughness: 0.32 });
  const key = new T.DirectionalLight(0xc8e6ff, 4);
  key.position.set(-3, 7, 2);
  const rim = new T.DirectionalLight(0x547aff, 6);
  rim.position.set(2, 3, -5);
  scene.add(key, rim, new T.AmbientLight(0x7fa1ff, 1.3));
  const ink = (color, opacity = 1) =>
    new T.MeshBasicMaterial({ color, transparent: true, opacity, depthWrite: false });
  const line = (points, color, opacity, parent = root) => {
    const obj = new T.Line(
      new T.BufferGeometry().setFromPoints(points),
      new T.LineBasicMaterial({ color, transparent: true, opacity, depthWrite: false }),
    );
    parent.add(obj);
    return obj;
  };
  function mesh(parent, geometry, material, y = 0) {
    const part = new T.Mesh(geometry, material);
    part.position.y = y;
    parent.add(part);
    return part;
  }
  function ring(parent, r, y, m, width = 0.007) {
    const shape = mesh(parent, new T.TorusGeometry(r, width, 6, 80), m, y);
    shape.rotation.x = Math.PI / 2;
    return shape;
  }
  const v = (x, y, z) => new T.Vector3(x, y, z);
  const dots = [];
  for (let i = -35; i <= 35; i++) for (let j = -24; j <= 24; j++) dots.push(i * 0.16, -0.14, j * 0.16);
  const grid = new T.BufferGeometry();
  grid.setAttribute("position", new T.Float32BufferAttribute(dots, 3));
  root.add(
    new T.Points(
      grid,
      new T.PointsMaterial({ color: 0x7198f9, size: 0.013, transparent: true, opacity: 0.45 }),
    ),
  );
  for (let i = 1; i <= 5; i++) ring(root, i * 0.87, -0.14, ink(0x678fd9, 0.23), 0.003);
  const ticks = [];
  for (let i = 0; i < 160; i++) {
    const a = (i * tau) / 160;
    for (const r of [3.56, i % 5 === 0 ? 3.73 : 3.61]) ticks.push(v(Math.cos(a) * r, -0.14, Math.sin(a) * r));
  }
  root.add(
    new T.LineSegments(
      new T.BufferGeometry().setFromPoints(ticks),
      new T.LineBasicMaterial({ color: 0x789fcf, transparent: true, opacity: 0.53 }),
    ),
  );
  const nodes = Object.entries(coordinates).map(([id, pos]) => {
    const device = id.startsWith("workstation"),
      gateway = id === "gateway";
    const group = new T.Group();
    root.add(group);
    const [x, , z] = pos;
    group.position.set(x * 1.24, -0.13, z * 0.93);
    if (gateway) group.position.set(0, -0.13, 0);
    const paint = ink(0x77baff),
      aura = ink(0x77baff, 0.14),
      r = gateway ? 0.39 : device ? 0.175 : 0.235;
    mesh(group, new T.CylinderGeometry(r * 1.28, r * 1.36, 0.08, 48), dark, 0.05);
    ring(group, r * 1.26, 0.09, paint);
    ring(group, r * 1.55, 0.01, aura, 0.015);
    mesh(group, new T.CylinderGeometry(r, r * 1.18, 0.07, 48), steel, 0.14);
    const layers = gateway ? 4 : device ? 1 : 2;
    for (let i = 0; i < layers; i++) {
      const y = 0.22 + i * 0.117;
      const base = mesh(group, new T.CylinderGeometry(r * 0.88, r * 0.94, 0.105, device ? 6 : 8), dark, y);
      base.rotation.y = Math.PI / 8;
      mesh(
        group,
        new T.CylinderGeometry(r * 0.91, r * 0.91, 0.018, device ? 6 : 8),
        paint,
        y + 0.055,
      ).rotation.y = Math.PI / 8;
    }
    const top = 0.25 + layers * 0.117;
    mesh(group, new T.CylinderGeometry(r * 0.79, r * 0.85, 0.045, 16), dark, top - 0.067);
    ring(group, r * 0.62, top - 0.04, paint, 0.006);
    const gem = mesh(group, new T.OctahedronGeometry(r * 0.43), steel, top + 0.08);
    mesh(
      gem,
      new T.OctahedronGeometry(r * 0.46),
      new T.MeshBasicMaterial({ color: paint.color, wireframe: true }),
    ).material.color = paint.color;
    const wave = ring(group, r * 1.3, 0.019, aura, 0.011);
    const beacon = mesh(group, new T.CylinderGeometry(0.015, r * 0.63, 1.3, 18, 1, true), aura, top + 0.58);
    const anchor = group.position.clone();
    anchor.y += top + 0.1;
    return { id, device, gateway, paint, aura, wave, beacon, group, anchor, gem };
  });
  const pos = Object.fromEntries(nodes.map((n) => [n.id, n.anchor]));
  for (const n of nodes) {
    if (n.gateway) continue;
    const p = n.anchor.clone();
    p.y = -0.105;
    n.connection = line([p, v(p.x * 0.48, -0.105, p.z), v(0, -0.105, 0)], 0x76b8ff, 0.39);
  }
  const paths = [],
    ball = new T.SphereGeometry(1, 8, 6);
  function pathAt(i) {
    if (paths[i]) return paths[i];
    const group = new T.Group();
    root.add(group);
    const arc = line(
      Array.from({ length: 49 }, () => v(0, 0, 0)),
      0xffffff,
      0.75,
      group,
    );
    arc.frustumCulled = false;
    const trail = Array.from({ length: 11 }, (_, j) => mesh(group, ball, ink(0xffffff, 1 - j * 0.087)));
    return (paths[i] = { arc, group, trail });
  }
  let tilt = 0.64,
    angle = -0.14,
    magnification = 1,
    previous = 0;
  return (ctx, w, h, dpr, state, t) => {
    const { pitch, yaw, zoom, links, highlighted, hover, selected } = state;
    const dt = Math.min(50, t - previous);
    previous = t;
    const spring = t ? 1 - Math.exp(-dt / 95) : 1;
    tilt += (pitch - tilt) * spring;
    angle += (yaw - angle) * spring;
    magnification += (zoom - magnification) * spring;
    const ratio = Math.min(1.75, dpr, 2400 / w);
    if (
      renderer.domElement.width !== Math.floor(w * ratio) ||
      renderer.domElement.height !== Math.floor(h * ratio)
    ) {
      renderer.setPixelRatio(ratio);
      renderer.setSize(w, h, false);
    }
    camera.aspect = w / h;
    camera.position.z = Math.max(9.5, 18.7 / camera.aspect) / magnification;
    camera.updateProjectionMatrix();
    root.rotation.set(tilt, angle, 0, "XYZ");
    root.position.y = -0.015;
    for (const n of nodes) {
      n.group.visible = visible(n.id);
      if (n.connection) n.connection.visible = !state.upload && n.group.visible;
      const focus = n.id === hover || n.id === selected,
        hot = highlighted.has(n.id);
      n.paint.color.set(hot ? 0xff4568 : focus ? 0xffffff : n.device ? 0x82aaff : 0x59f3ff);
      n.aura.color.copy(n.paint.color);
      n.gem.rotation.y = t * 0.001;
      const phase = (t * 0.00065 + n.anchor.x + 5) % 1;
      n.aura.opacity = (hot || focus ? 0.48 : 0.18) * (1 - phase);
      n.beacon.visible = focus || hot || n.gateway;
      n.wave.scale.setScalar(1 + phase * (hot ? 1.8 : 0.6));
      n.group.scale.y = focus ? 1.16 : 1;
    }
    paths.forEach((p) => (p.group.visible = false));
    links.forEach(([a, b, count], i) => {
      if (!pos[a] || !pos[b] || a === b) return;
      const item = pathAt(i),
        { group, arc, trail } = item;
      group.visible = true;
      const hot = highlighted.has(a) || highlighted.has(b),
        focus = selected || hover;
      const color = hot ? 0xff547c : 0x68daff;
      const dim = focus && a !== focus && b !== focus;
      arc.material.color.set(color);
      arc.material.opacity = dim ? 0.15 : hot ? 0.97 : 0.64;
      if (item.key !== a + b) {
        item.key = a + b;
        const mid = pos[a].clone().lerp(pos[b], 0.5);
        mid.y += 0.36 + pos[a].distanceTo(pos[b]) * 0.24;
        item.curve = new T.QuadraticBezierCurve3(pos[a], mid, pos[b]);
        arc.geometry.setFromPoints(item.curve.getPoints(48));
      }
      trail.forEach((part, j) => {
        const f = (t / (hot ? 1200 : 2050) + i * 0.371 + 1 - j * 0.012) % 1;
        item.curve.getPoint(f, part.position);
        part.scale.setScalar((0.028 + Math.min(count, 10) * 0.0035) * (1 - j * 0.073));
        part.material.color.set(j ? color : 0xffffff);
        part.visible = !dim || !j;
      });
    });
    renderer.render(scene, camera);
    ctx.drawImage(renderer.domElement, 0, 0, w, h);
    const points = nodes.filter((n) => n.group.visible)
      .map((n) => {
        const p = n.anchor.clone().applyMatrix4(root.matrixWorld).project(camera);
        return {
          id: n.id,
          x: ((p.x + 1) * w) / 2,
          y: ((1 - p.y) * h) / 2,
          depth: p.z,
          priority: n.id === selected || n.id === hover ? 2 : highlighted.has(n.id) ? 1 : 0,
          color: "#" + n.paint.color.getHexString(),
          device: n.device,
        };
      })
      .sort((a, b) => b.priority - a.priority);
    const used = [],
      font = Math.max(10, Math.min(14, h * 0.029));
    ctx.font = "600 " + font + "px Manrope, sans-serif";
    ctx.textAlign = "center";
    for (const { x, y, id, color, priority, device } of points) {
      const glow = ctx.createRadialGradient(x, y, 0, x, y, priority ? 55 : 26);
      glow.addColorStop(0, color + "89");
      glow.addColorStop(1, color + "00");
      ctx.fillStyle = glow;
      ctx.fillRect(x - 56, y - 56, 112, 112);
      if (!priority && device && w < 455) continue;
      const label =
        !state.upload && device && !priority && w < 980
          ? "WS " + id.split("-")[1]
          : state.upload ? names[id].slice(0, 24) : names[id].replace("Other internal services", "Internal services");
      const half = ctx.measureText(label).width / 2 + 6,
        xx = Math.max(half, Math.min(w - half, x));
      const yy = [-18, -39, 36, 57]
        .map((offset) => y + (offset * font) / 11)
        .find(
          (n) =>
            n > 18 &&
            n < h - 9 &&
            !used.some((p) => Math.abs(xx - p.x) < half + p.half && Math.abs(n - p.y) < font + 10) &&
            !points.some((p) => p.id !== id && Math.abs(p.x - xx) < half + 6 && Math.abs(n - p.y - 5) < 17),
        );
      if (!yy) continue;
      used.push({ x: xx, y: yy, half });
      ctx.fillStyle = "#040b1be0";
      ctx.strokeStyle = color + (priority ? "ef" : "4d");
      ctx.beginPath();
      ctx.roundRect(xx - half, yy - font - 4, half * 2, font + 10, 5);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = priority ? color : "#e0ebff";
      ctx.fillText(label, xx, yy);
    }
    return points.sort((a, b) => b.depth - a.depth);
  };
}
