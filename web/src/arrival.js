import sound from "./assets/arrival.wav";
import moon from "./assets/2k_moon.jpg";

export function arrival(paused) {
  const root = document.documentElement;
  const curtain = document.querySelector("#arrival");
  const control = document.querySelector("#arrival-sound");
  const brand = document.querySelector(".brand");
  const audio = new Audio(sound.replace("data:audio/wave;", "data:audio/wav;"));
  audio.volume = .45;
  let start = null;
  const active = root.classList.contains("arriving") && scrollY < 2;
  const mark = brand.cloneNode(true);
  mark.removeAttribute("href");
  mark.className = "arrival-mark";
  curtain.append(mark);
  const fallback = document.createElement("div");
  fallback.className = "moon-fallback";
  fallback.style.backgroundImage = "url(" + moon + ")";
  document.querySelector(".space").append(fallback);

  function label(playing) {
    const name = playing ? "Mute opening sound" : paused() ? "Play opening sound" : "Replay opening with sound";
    control.title = name;
    control.setAttribute("aria-label", name);
    control.classList.toggle("sounding", playing);
  }
  audio.onplaying = () => label(true);
  audio.onpause = () => label(false);

  function begin() {
    if (!paused()) {
      start = performance.now();
      root.classList.add("arriving");
      curtain.getAnimations({subtree:true}).forEach(animation => {
        animation.currentTime = 0;
      });
    }
    audio.currentTime = 0;
    audio.play().catch(() => label(false));
  }
  function finish() {
    start = null;
    root.classList.remove("arriving");
    audio.pause();
  }
  control.onclick = () => {
    if (!audio.paused) audio.pause();
    else begin();
  };
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) finish();
  });
  document.querySelector("#motion").addEventListener("click", () => {
    if (paused()) finish();
    label(!audio.paused);
  });
  if (active) begin();
  else finish();
  return {
    active,
    elapsed(now) {
      if (start === null) return 6;
      const seconds = (now - start) / 1000;
      if (seconds >= 5.25 || scrollY > 12 || paused()) {
        finish();
        return 6;
      }
      return seconds;
    },
  };
}
