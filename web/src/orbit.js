import * as T from "three";
import moon from "./assets/2k_moon.jpg";
import { arrival } from "./arrival.js";
import night from "./assets/2k_earth_nightmap.jpg";
import clouds from "./assets/2k_earth_clouds.jpg";
import land from "./assets/2k_earth_daymap.jpg";
import { animate, stagger, inView } from "motion";
const $ = (s) => document.querySelector(s),
  tau = Math.PI * 2;
const mix = T.MathUtils.lerp,
  smooth = (a, b, x) => T.MathUtils.smoothstep(x, a, b);
const vertex = `varying vec2 vUv; varying vec3 norm;
void main(){ vUv=uv; norm=normalMatrix*normal; gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.); }`;

function planet(scene) {
  const root = new T.Group(),
    loader = new T.TextureLoader();
  const map = (url) => {
    const m = loader.load(url, () => window.dispatchEvent(new Event("texture-ready")));
    m.wrapS = T.RepeatWrapping;
    m.anisotropy = 4;
    return { value: m };
  };
  const uniforms = { lunar: map(moon), blend: { value: 0 }, lightsMap: map(night), clouds: map(clouds), land: map(land), clock: { value: 0 } };
  const earth = new T.Mesh(
    new T.SphereGeometry(1, 192, 128),
    new T.ShaderMaterial({
      uniforms,
      vertexShader: vertex,
      fragmentShader: `
 varying vec3 norm; varying vec2 vUv;
 uniform sampler2D lightsMap,clouds,land,lunar; uniform float clock,blend;
 void main(){
 vec3 n=normalize(norm); float rim=1.-max(0.,n.z);
 float day=.11+.89*smoothstep(-.3,1.,dot(n,normalize(vec3(-.36,1.,-.13))));
 vec3 tex=texture2D(land,vUv).rgb;
 float earth=dot(tex,vec3(.48,.48,.04));
 float cloud=texture2D(clouds,vUv+vec2(clock*.0006,0.)).r;
 float cities=texture2D(lightsMap,vUv).r;
 float city=pow(smoothstep(.025,.98,cities),1.32);
 vec3 color=vec3(.005,.012,.026)+day*vec3(.125,.26,.5)*(.11+earth*1.45+cloud*.76);
 color+=vec3(.62,.82,1.0)*city*(1.-.55*cloud);
 color+=vec3(.085,.25,.63)*pow(rim,3.)+vec3(.42,.84,1.)*pow(rim,15.);
 float rock=texture2D(lunar,vUv).r;
 float relief=clamp((rock-.36)*1.75+.35,.04,1.);
 vec3 surface=vec3(.004,.009,.024)+vec3(.31,.45,.73)*relief*day;
 surface+=vec3(.08,.21,.63)*pow(rim,4.)+vec3(.56,.78,1.)*pow(rim,22.);
 gl_FragColor=vec4(mix(color,surface,blend),1.);}`,
    }),
  );
  root.add(earth);
  const halo = new T.Mesh(
    new T.PlaneGeometry(3.6, 3.6),
    new T.ShaderMaterial({
      transparent: true,
      depthWrite: false,
      blending: T.AdditiveBlending,
      vertexShader: vertex,
      fragmentShader: `varying vec2 vUv;
 void main(){vec2 p=(vUv-.5)*3.6;float d=abs(length(p)-1.);
 float g=.54+.46*p.y;
 vec3 col=g*(vec3(.1,.29,1.)*(exp(-d*45.)+.22*exp(-d*6.))+vec3(.56,.92,1.)*exp(-d*230.));
 vec2 q=p-vec2(-.38,.925);float flare=.0025/(.001+dot(q,q)*4.);
 col+=vec3(.42,.69,1.)*flare;
 gl_FragColor=vec4(col,1.);}`,
    }),
  );
  halo.position.z = 1.05;
  root.add(halo);
  // Great-circle links, lifted above the rotating surface.
  const net = new T.Group();
  earth.add(net);
  const xyz = (lat, lon) =>
    new T.Vector3().setFromSphericalCoords(1.004, ((90 - lat) * tau) / 360, ((lon + 90) * tau) / 360);
  const sites = [
    [51, -0.1],
    [40, -74],
    [19, 73],
    [35, 139],
    [1, 104],
    [25, 55],
    [48, 2],
    [31, 121],
    [37, -122],
    [-33, 151],
    [-23, -46],
    [30, 31],
    [52, 13],
    [6, 3],
    [13, 80],
  ];
  const routes = [];
  const dot = new T.SphereGeometry(0.004, 8, 6),
    white = new T.MeshBasicMaterial({ color: 0xcafaff });
  const stroke = new T.LineBasicMaterial({ color: 0x65baff, transparent: true, opacity: 0.48 });
  for (const [i, j] of [
    [0, 1],
    [0, 5],
    [6, 11],
    [6, 2],
    [5, 4],
    [2, 7],
    [4, 3],
    [7, 3],
    [2, 4],
    [7, 9],
    [8, 1],
    [1, 10],
    [6, 13],
    [13, 11],
    [12, 7],
    [14, 5],
    [11, 2],
  ]) {
    const a = xyz(...sites[i]),
      b = xyz(...sites[j]),
      path = [];
    for (let k = 0; k <= 80; k++) {
      const f = k / 80;
      path.push(
        a
          .clone()
          .lerp(b, f)
          .normalize()
          .multiplyScalar(1.004 + 0.18 * a.distanceTo(b) * Math.sin(Math.PI * f)),
      );
    }
    const line = new T.Line(new T.BufferGeometry().setFromPoints(path), stroke);
    const pin = new T.Mesh(dot, white),
      packet = new T.Mesh(dot, white);
    pin.position.copy(a);
    net.add(line, pin, packet);
    routes.push({ path, packet });
  }
  scene.add(root);
  return (time, x, y, size, phase, lunar) => {
    uniforms.blend.value = lunar;
    net.visible = lunar < .45;
    uniforms.clock.value = time;
    root.position.set(x, y, -4);
    root.scale.setScalar(size);
    earth.rotation.order = "ZXY";
    earth.rotation.set(
      0.37 + 0.16 * Math.sin(phase),
      -2.72 + time * 0.017 + phase * 0.36,
      -0.22 + phase * 0.15,
    );
    routes.forEach(({ path, packet }, i) => {
      const index = ((time * 0.19 + i * 0.23) % 1) * 80,
        k = Math.floor(index);
      packet.position.lerpVectors(path[k], path[k + 1], index - k);
    });
  };
}

// An optical data diode with independently moving aperture, rails and marker rings.
function instrument(scene) {
  const core = new T.Group();
  scene.add(core);
  const steel = new T.MeshStandardMaterial({ color: 0x667a99, metalness: 0.72, roughness: 0.34 });
  const carbon = new T.MeshStandardMaterial({ color: 0x161f32, metalness: 0.48, roughness: 0.46 });
  const light = new T.MeshBasicMaterial({ color: 0xa2edff }),
    blue = new T.MeshBasicMaterial({ color: 0x428dff });
  const rim = (r, w, z, m, group = core) => {
    const mesh = new T.Mesh(new T.TorusGeometry(r, w, 16, 150), m);
    mesh.position.z = z;
    group.add(mesh);
    return mesh;
  };
  const rings = [];
  for (let i = 0; i < 4; i++) {
    const g = new T.Group();
    core.add(g);
    rings.push(g);
    const r = 0.98 - i * 0.113;
    rim(r, 0.068, 0, i % 2 ? carbon : steel, g);
    rim(r + 0.025, 0.007, 0.065, i % 2 ? blue : light, g);
    rim(r - 0.028, 0.012, 0.06, steel, g);
    const n = i % 2 ? 72 : 24;
    const ticks = new T.InstancedMesh(new T.BoxGeometry(0.019, 0.076, 0.025), i % 2 ? steel : light, n);
    const dummy = new T.Object3D();
    for (let j = 0; j < n; j++) {
      const a = (tau * j) / n;
      dummy.position.set(-r * Math.sin(a), r * Math.cos(a), 0.073);
      dummy.rotation.z = a;
      dummy.scale.y = j % 3 ? 0.42 : 1;
      dummy.updateMatrix();
      ticks.setMatrixAt(j, dummy.matrix);
    }
    g.add(ticks);
  }
  const blades = new T.Group();
  core.add(blades);
  for (let i = 0; i < 12; i++) {
    const a = (i * tau) / 12;
    const fin = new T.Mesh(new T.BoxGeometry(0.19, 0.38, 0.052), i % 2 ? steel : carbon);
    fin.position.set(-0.5 * Math.sin(a), 0.5 * Math.cos(a), 0);
    fin.rotation.z = a + 0.46;
    blades.add(fin);
  }
  const barrel = new T.Mesh(new T.CylinderGeometry(0.35, 0.35, 0.54, 96, 1, true), carbon);
  barrel.rotation.x = Math.PI / 2;
  core.add(barrel);
  for (let i = 0; i < 6; i++) rim(0.344, 0.006, i * 0.09 - 0.22, i % 2 ? blue : light);
  const wires = new T.Group();
  core.add(wires);
  for (let i = 0; i < 3; i++)
    rim(1.15 + i * 0.08, 0.002, 0, i === 1 ? light : steel, wires).rotation.x = i * 0.16;
  const flux = new T.BufferGeometry(),
    particles = [];
  for (let i = 0; i < 1200; i++) {
    let a = Math.random() * tau,
      r = Math.random() * 0.305;
    particles.push(Math.cos(a) * r, Math.sin(a) * r, Math.random() * 3 - 1.5);
  }
  flux.setAttribute("position", new T.Float32BufferAttribute(particles, 3));
  const cloud = new T.Points(
    flux,
    new T.ShaderMaterial({
      uniforms: { time: { value: 0 } },
      transparent: true,
      blending: T.AdditiveBlending,
      vertexShader: `uniform float time; varying float alpha;void main(){vec3 p=position;p.z=mod(p.z+time*.65,3.)-1.5;alpha=1.-abs(p.z/1.5);gl_Position=projectionMatrix*modelViewMatrix*vec4(p,1.);gl_PointSize=2.;}`,
      fragmentShader: `varying float alpha;void main(){gl_FragColor=vec4(.42,.76,1.,alpha);}`,
    }),
  );
  core.add(cloud);
  const sun = new T.DirectionalLight(0xe9f6ff, 5);
  sun.position.set(-3, 5, 2);
  const side = new T.DirectionalLight(0x397eff, 8);
  side.position.set(4, -2, -2);
  scene.add(sun, side, new T.AmbientLight(0x98beff, 0.63));
  return (p, time, aspect, mobile, mouse) => {
    core.visible = p > 0.22 && p < 2.31;
    if (!core.visible) return;
    const arrive = smooth(0.22, 0.84, p),
      exit = smooth(1.28, 2.3, p);
    core.position.set(
      (1 - exit) * aspect * ((mobile ? 0 : 0.205) + 0.65 * (1 - arrive)),
      (1 - exit) * ((mobile ? 0.158 : 0) - 0.38 * (1 - arrive)),
      0,
    );
    core.scale.setScalar((mobile ? Math.min(0.185, aspect * 0.33) : 0.32) * arrive * (1 + exit ** 6 * 24));
    core.rotation.set(
      (1 - exit) * (0.22 + mouse.y * 0.16),
      (1 - exit) * (-2.6 + arrive * 2.04 + mouse.x * 0.16),
      time * 0.038,
    );
    rings.forEach((g, i) => {
      g.position.z = (i - 1.5) * (0.13 + 0.23 * Math.sin((p - 0.3) * 1.9) ** 2) * (1 - exit);
      g.rotation.z = time * (i % 2 ? 0.15 : -0.15) + p * i * 0.57;
    });
    wires.rotation.y = (1 - exit) * Math.sin(time * 0.5) * 0.37;
    blades.rotation.z = -time * 0.18;
    cloud.material.uniforms.time.value = time;
  };
}
export function orbit(paused) {
  const canvas = $("#sky"),
    hero = $(".hero-body"),
    caption = $(".caption"),
    sensor = $("#sensor");
  const nav = [...document.querySelectorAll(".rail a")];
  const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const opening = arrival(paused);
  if (!reduced) {
    animate(
      ".hero-body > *",
      { opacity: [0, 1], y: [36, 0] },
      { duration: 0.85, delay: stagger(0.09, { startDelay: opening.active ? 1.35 : 0.08 }), ease: [0.18, 0.74, 0.15, 1] },
    );
    inView(".showcase:not(#coverage)", (section) => {
      if (!paused())
        animate(section.children, { opacity: [0, 1], y: [55, 0] }, { duration: 0.7, delay: stagger(0.1) });
    });
  }
  const scene = new T.Scene(),
    cam = new T.OrthographicCamera(-1, 1, 0.5, -0.5, 0.1, 20);
  cam.position.z = 6;
  let renderer, globe, lens, stars;
  try {
    renderer = new T.WebGLRenderer({
      canvas,
      alpha: true,
      antialias: true,
      powerPreference: "high-performance",
    });
    globe = planet(scene);
    lens = instrument(scene);
    const positions = [];
    for (let i = 0; i < 6500; i++)
      positions.push(Math.random() * 5 - 2.5, Math.random() * 2 - 1, -8 + Math.random());
    const geom = new T.BufferGeometry();
    geom.setAttribute("position", new T.Float32BufferAttribute(positions, 3));
    stars = new T.Points(
      geom,
      new T.PointsMaterial({
        size: 1.25,
        sizeAttenuation: false,
        color: 0xb3cfff,
        transparent: true,
        opacity: 0.55,
      }),
    );
    scene.add(stars);
    renderer.domElement.addEventListener("webglcontextlost", () => document.body.classList.add("orbit-fallback"));
    renderer.domElement.addEventListener("webglcontextrestored", () => document.body.classList.remove("orbit-fallback"));
    document.body.classList.add("webgl");
  } catch (err) {
    console.warn("Static orbit fallback", err);
    document.body.classList.add("orbit-fallback");
    renderer = null;
  }
  const mouse = new T.Vector2(),
    target = new T.Vector2();
  window.addEventListener("pointermove", (e) =>
    target.set(e.clientX / innerWidth - 0.5, e.clientY / innerHeight - 0.5),
  );
  let width,
    height,
    time = 0,
    last = 0,
    lastScroll = -1,
    flight = scrollY / innerHeight;
  window.addEventListener("texture-ready", () => (lastScroll = -1));
  function frame(now) {
    requestAnimationFrame(frame);
    const dt = Math.min(125, now - last);
    if (dt < 12) return;
    last = now;
    let w = canvas.clientWidth,
      h = canvas.clientHeight;
    if (paused() && lastScroll === scrollY && width === w && height === h) return;
    if (w !== width || h !== height) {
      width = w;
      height = h;
      cam.right = w / h / 2;
      cam.left = -cam.right;
      cam.updateProjectionMatrix();
      renderer?.setPixelRatio(Math.min(devicePixelRatio, 1.65, 1850 / w));
      renderer?.setSize(w, h, false);
    }
    if (!paused()) {
      time += dt / 1000;
      mouse.lerp(target, 0.06);
    }
    lastScroll = scrollY;
    const p = scrollY / h,
      a = w / h,
      mobile = a < 0.98;
    flight = paused() || Math.abs(flight - p) > 1.8 ? p : mix(flight, p, 1 - Math.exp(-dt / 80));
    const phase = paused() ? (p < 0.62 ? 0 : p < 1.8 ? 1 : 2.4) : flight;
    const elapsed = opening.elapsed(now);
    const intro = 1 - Math.pow(1 - smooth(1, 4.1, elapsed), 2);
    const lunar = 1 - smooth(3.45, 5.25, elapsed);
    $("#arrival-sound").hidden = p > .18;
    const into = smooth(0, 1.25, phase),
      out = smooth(1.3, 2.34, phase),
      tail = smooth(2.6, 4.55, phase);
    const fade = smooth(0.22, 0.75, p);
    hero.style.opacity = 1 - fade;
    hero.inert = fade > 0.94;
    hero.style.translate = "0 " + -fade * 60 + "px";
    const reveal = smooth(0.42, 0.79, p) * (1 - smooth(1.28, 1.78, p));
    sensor.style.setProperty("--show", reveal);
    caption.inert = reveal < 0.4;
    const appear = paused() ? 1 : smooth(1.9, 2.175, phase);
    document.getElementById("coverage").style.opacity = appear;
    document.getElementById("coverage").style.translate = "0 " + (1 - appear) * 95 + "px";
    document.querySelector("header").classList.toggle("scrolled", p > 0.18);
    const chapter = nav.filter((el) => $(el.hash).getBoundingClientRect().top < h * 0.45).length - 1;
    nav.forEach((el, i) => el.classList.toggle("active", i === chapter));
    if (!renderer) return;
    const size = mix(mobile ? 0.67 : 1.13, 0.85, into) + tail * 0.35;
    const top = mix(mobile ? 0.21 : 0.265, 0.66, into) + 0.89 * (1 - intro) + out * 0.06 - 0.16 * tail;
    globe(
      time,
      a * (mix(mobile ? 0.25 : 0.31, 0.015, into) + 0.19 * out - 0.47 * tail) + mouse.x * 0.022,
      0.5 - top - size + mouse.y * 0.018,
      size,
      phase,
      lunar,
    );
    lens(phase, time, a, mobile, mouse);
    stars.rotation.z = time * 0.003 - phase * 0.09;
    stars.position.x = mouse.x * 0.04;
    renderer.render(scene, cam);
  }
  requestAnimationFrame(frame);
}
