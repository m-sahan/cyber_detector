/* Boot screen. The four squares of the logo light up one by one while the status
 * line names the data structures being prepared. The screen leaves only when the
 * animation has finished AND the first data has arrived from the server, so it is a
 * real loading screen and not just a delay.
 */
(() => {
  "use strict";

  const boot = document.getElementById("boot");
  if (!boot) return;

  const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const STEP_MS = reduced ? 0 : 420;
  const GIVE_UP_MS = 8000; // if the server never answers, show the dashboard anyway
  const steps = [
    "Loading hash tables",
    "Building the CIDR prefix trie",
    "Compiling the Aho-Corasick automaton",
    "Connecting to the detection engine",
  ];

  const line = document.getElementById("boot-line");
  const fill = document.getElementById("boot-fill");
  let animationDone = false;
  let dataReady = Boolean(window.__dashboardReady);
  let closed = false;

  function close() {
    if (closed) return;
    closed = true;
    boot.classList.add("done");
    document.documentElement.classList.remove("booting");
    setTimeout(() => boot.remove(), reduced ? 0 : 500);
  }

  function maybeClose() {
    if (animationDone && dataReady) close();
  }

  function run(i) {
    if (i >= steps.length) {
      line.textContent = "Ready";
      animationDone = true;
      setTimeout(maybeClose, reduced ? 0 : 250);
      return;
    }
    document.getElementById(`boot-sq-${i}`).classList.add("lit");
    line.textContent = `${steps[i]}…`;
    fill.style.width = `${((i + 1) / steps.length) * 100}%`;
    setTimeout(() => run(i + 1), STEP_MS);
  }

  document.addEventListener("dashboard:ready", () => {
    dataReady = true;
    maybeClose();
  });
  setTimeout(close, GIVE_UP_MS);
  run(0);
})();
