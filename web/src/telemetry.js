// Keep live run totals separate from the selected inspection frame.
export function charts(duration, names, onInspect, onSelect) {
  const bars = document.querySelector("#bars"),
    sources = document.querySelector("#sources");
  const slots = [];
  for (let i = 0; i < duration; i++) {
    const item = document.createElement("button");
    item.disabled = true;
    item.onclick = () => onInspect(i);
    item.innerHTML = "<i></i>";
    bars.append(item);
    slots.push(item);
  }
  return (frames, second, running) => {
    const max = Math.max(1, ...frames.map((f) => f.flows));
    slots.forEach((item, i) => {
      const tick = frames[i];
      item.disabled = running || !tick;
      item.title = tick
        ? "t+" + i + "s · " + tick.flows + " flows" + (tick.alerts.length ? " · Alert" : "")
        : "No data";
      item.setAttribute("aria-label", item.title);
      item.classList.toggle("danger", !!tick?.alerts.length);
      item.classList.toggle("at", second === i);
      item.firstChild.style.height = tick ? (tick.flows / max) * 100 + "%" : "2px";
    });
    const totals = new Map();
    for (const [id, , n] of frames[second]?.links || []) totals.set(id, (totals.get(id) || 0) + n);
    const sorted = [...totals].sort((a, b) => b[1] - a[1]).slice(0, 4);
    document.querySelector("#frame-time").textContent = second < 0 ? "Awaiting traffic" : "t+" + second + "s";
    sources.replaceChildren();
    if (!sorted.length) sources.textContent = "Start a replay to see source activity.";
    for (const [id, n] of sorted) {
      const button = document.createElement("button");
      button.textContent = names[id];
      const count = document.createElement("b");
      count.textContent = n;
      button.append(count);
      button.style.setProperty("--amount", (n / sorted[0][1]) * 100 + "%");
      button.onclick = () => onSelect(id);
      sources.append(button);
    }
  };
}
