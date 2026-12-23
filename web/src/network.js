import * as T from "three";
const tau = 2 * Math.PI;
export function createNetwork(coordinates, names, preview) {
  const renderer = new T.WebGLRenderer({ alpha: true, antialias: true });
  const scene = new T.Scene(),
    camera = new T.PerspectiveCamera(32, 1, 0.1, 100);
  const root = new T.Group();
  scene.add(root);
  const ink = new T.LineBasicMaterial({ color: 0x6199ec, transparent: true, opacity: 0.23 });
  const glass = new T.MeshPhongMaterial({ color: 0x08172e, shininess: 95, specular: 0x8dceff });
  const light = new T.DirectionalLight(0xf1f7ff, 3);
  light.position.set(-2, 4, 3);
  scene.add(light, new T.AmbientLight(0x799bff, 1));
  const makeLine = (points, material = ink) =>
    new T.Line(new T.BufferGeometry().setFromPoints(points), material);
  for (let i = 1; i <= 5; i++) {
    let pts = [];
    for (let j = 0; j <= 128; j++)
      pts.push(
        new T.Vector3(Math.cos((tau * j) / 128) * i * 0.82, -0.28, Math.sin((tau * j) / 128) * i * 0.82),
      );
    root.add(makeLine(pts));
  }
  const dust = [];
  for (let i = 0; i < 3000; i++) {
    const r = Math.random() * 4.8,
      a = Math.random() * tau;
    dust.push(r * Math.cos(a), -0.28 + Math.random() * 0.08, r * Math.sin(a));
  }
  const grid = new T.BufferGeometry();
  grid.setAttribute("position", new T.Float32BufferAttribute(dust, 3));
  root.add(
    new T.Points(
      grid,
      new T.PointsMaterial({ size: 0.014, color: 0x689eef, transparent: true, opacity: 0.48 }),
    ),
  );
  const sphere = new T.SphereGeometry(1, 22, 16),
    circle = new T.TorusGeometry(1, 0.025, 6, 56);
  const nodes = Object.entries(coordinates).map(([id, pos]) => {
    const device = id.startsWith("workstation");
    const group = new T.Group(),
      surface = new T.Mesh(sphere, glass);
    group.position.fromArray(pos);
    group.position.y += 0.14;
    const r = id === "gateway" ? 0.245 : device ? 0.108 : 0.15;
    surface.scale.setScalar(r);
    const paint = new T.MeshBasicMaterial();
    const ring = new T.Mesh(circle, paint),
      bead = new T.Mesh(sphere, paint);
    ring.scale.setScalar(r * 1.38);
    bead.scale.setScalar(r * 0.37);
    bead.position.z = r;
    group.add(surface, ring, bead);
    root.add(group);
    return { id, group, device, r, ring, paint };
  });
  const positions = Object.fromEntries(nodes.map((n) => [n.id, n.group.position]));
  for (const n of nodes) root.add(makeLine([n.group.position, positions.gateway]));
  const pool = [];
  return (ctx, w, h, dpr, state, t) => {
    const { pitch, yaw, zoom, links, highlighted, hover, selected } = state;
    const ratio = Math.min(1.6, dpr);
    if (
      renderer.domElement.width !== Math.floor(w * ratio) ||
      renderer.domElement.height !== Math.floor(h * ratio)
    ) {
      renderer.setPixelRatio(ratio);
      renderer.setSize(w, h, false);
    }
    camera.aspect = w / h;
    camera.position.z = Math.max(7.85, 12 / camera.aspect) / zoom;
    camera.updateProjectionMatrix();
    root.rotation.order = "YXZ";
    root.rotation.set(pitch, yaw, 0, "XYZ");
    root.position.y = -0.13;
    const inv = root.quaternion.clone().invert();
    for (const n of nodes) {
      const focus = n.id === selected || n.id === hover,
        hot = highlighted.has(n.id);
      n.paint.color.set(hot ? 0xff4568 : focus ? 0xffffff : n.device ? 0x78a7ff : 0x65eeff);
      n.group.quaternion.copy(inv);
      n.ring.scale.setScalar(n.r * (focus ? 1.95 : hot ? 1.65 + 0.22 * Math.sin(t * 0.005) : 1.28));
    }
    pool.forEach((x) => (x.group.visible = false));
    links.forEach(([a, b, count], i) => {
      if (!positions[a] || !positions[b] || a === b) return;
      if (!pool[i]) {
        const group = new T.Group(),
          material = new T.LineBasicMaterial({ transparent: true, opacity: 0.75 });
        const path = makeLine(
          Array.from({ length: 49 }, () => new T.Vector3()),
          material,
        );
        path.frustumCulled = false;
        const packet = new T.Mesh(sphere, new T.MeshBasicMaterial());
        group.add(path, packet);
        root.add(group);
        pool[i] = { path, packet, group };
      }
      const item = pool[i],
        { group, path, packet } = item;
      group.visible = true;
      const color = highlighted.has(a) || highlighted.has(b) ? 0xff526f : 0x55ceff;
      path.material.color.set(color);
      packet.material.color.set(color);
      if (item.key !== a + b) {
        item.key = a + b;
        const mid = positions[a].clone().lerp(positions[b], 0.5);
        mid.y += 1.05;
        item.curve = new T.QuadraticBezierCurve3(positions[a], mid, positions[b]);
        path.geometry.setFromPoints(item.curve.getPoints(48));
      }
      packet.position.copy(item.curve.getPoint((t / 1700 + i * 0.37) % 1));
      packet.scale.setScalar(0.038 + Math.min(0.04, count * 0.005));
    });
    renderer.render(scene, camera);
    ctx.drawImage(renderer.domElement, 0, 0, w, h);
    const points = nodes
      .map((n) => {
        const pos = n.group.getWorldPosition(new T.Vector3()).project(camera);
        return {
          ...n,
          x: ((pos.x + 1) * w) / 2,
          y: ((1 - pos.y) * h) / 2,
          depth: pos.z,
          priority: n.id === selected || n.id === hover ? 2 : highlighted.has(n.id) ? 1 : 0,
        };
      })
      .sort((a, b) => b.priority - a.priority);
    const occupied = [];
    ctx.font = "600 11px Manrope, sans-serif";
    ctx.textAlign = "center";
    for (const n of points) {
      const { x, y, id, priority } = n;
      const color = "#" + n.paint.color.getHexString();
      const glow = ctx.createRadialGradient(x, y, 0, x, y, priority ? 48 : 24);
      glow.addColorStop(0, color + "82");
      glow.addColorStop(1, color + "00");
      ctx.fillStyle = glow;
      ctx.fillRect(x - 48, y - 48, 96, 96);
      if (!priority && n.device && (w < 490 || preview)) continue;
      const label =
        n.device && !priority
          ? "WS " + id.split("-")[1]
          : names[id].replace("Other internal services", "Internal services");
      const half = ctx.measureText(label).width / 2 + 3,
        xx = Math.min(w - half, Math.max(half, x));
      const offset = (id === "gateway" ? 35 : 25) * zoom;
      const yy = [y + offset, y - offset + 6, y + offset + 17, y - offset - 11].find(
        (v) =>
          v >= 11 &&
          v < h - 2 &&
          !occupied.some((b) => Math.abs(xx - b.x) < half + b.half && Math.abs(v - b.y) < 15) &&
          !points.some((b) => b !== n && Math.abs(b.x - xx) < half + 6 && Math.abs(v - b.y - 4) < 14),
      );
      if (!yy) continue;
      occupied.push({ x: xx, y: yy, half });
      ctx.strokeStyle = "#040b17";
      ctx.lineWidth = 4;
      ctx.strokeText(label, xx, yy);
      ctx.fillStyle = priority ? color : "#dfeeff";
      ctx.fillText(label, xx, yy);
    }
    return points.sort((a, b) => b.depth - a.depth);
  };
}
