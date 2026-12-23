import { illustration } from "./scenes.js";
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
  let current = 0;
  const $ = (id) => document.getElementById(id),
    show = illustration($("diagram"), paused);
  function select(i) {
    current = (i + slides.length) % slides.length;
    $("page-no").textContent = "0" + (current + 1) + " / 04";
    $("stage").innerHTML = "<h3>" + slides[current][0] + "</h3><p>" + slides[current][1] + "</p>";
    if (!paused()) animate($("stage"), { opacity: [0, 1], y: [20, 0] }, { duration: 0.5 });
    show(6 + current);
  }
  $("prev").onclick = () => select(current - 1);
  $("next").onclick = () => select(current + 1);
  select(0);
}
