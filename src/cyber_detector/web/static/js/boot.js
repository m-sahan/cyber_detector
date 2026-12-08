/* Boot screen. The four squares of the logo light up one by one while the status
 * line names the data structures being prepared. The screen leaves only when the
 * animation has finished AND (on the dashboard) the first data has arrived from the
 * server, so it is a real loading screen and not just a delay. It plays once per tab.
 */
(() => {
  "use strict";

  const boot = document.getElementById("boot");
  if (!boot) return;
  if (!document.documentElement.classList.contains("boot-pending")) {
    boot.remove(); // this tab already saw the boot screen
    return;
  }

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
  // The dashboard waits for its first data; other pages (login) have nothing to wait for.
  const needsData = boot.dataset.wait === "data";
  let animationDone = false;
  let dataReady = !needsData || Boolean(window.__dashboardReady);
  let closed = false;

  function close() {
    if (closed) return;
    closed = true;
    boot.classList.add("done");
    document.documentElement.classList.remove("booting", "boot-pending");
    try {
      sessionStorage.setItem("cd-booted", "1");
    } catch (err) {
      // ignore: the boot screen may simply play again next time
    }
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
