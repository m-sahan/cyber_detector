/* Attack simulator buttons (admins only). The server decides what to inject; this file
 * only posts the choice and reports the outcome. Text goes through textContent.
 */
(() => {
  "use strict";

  const catalog = JSON.parse(document.getElementById("catalog").textContent);
  const box = document.getElementById("sim-buttons");
  const status = document.getElementById("sim-status");
  const token = document.querySelector('meta[name="csrf-token"]').content;
  if (!box) return;

  async function launch(button, item) {
    button.disabled = true;
    status.textContent = `Starting ${item.label.toLowerCase()}…`;
    try {
      const res = await fetch("/api/simulate", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": token },
        body: JSON.stringify({ attack: item.key }),
      });
      if (res.status === 401) {
        window.location.assign("/login");
        return;
      }
      const data = await res.json();
      status.textContent = res.ok
        ? `${data.label}: ${data.events} events sent. Watch the timeline.`
        : data.error || "The server refused the request.";
    } catch (err) {
      status.textContent = "Could not reach the server.";
    } finally {
      // A short pause stops double clicks from stacking identical attacks.
      setTimeout(() => { button.disabled = false; }, 1500);
    }
  }

  for (const item of catalog) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "btn btn-ghost sim-btn";
    button.style.setProperty("--accent", item.color);
    const dot = document.createElement("span");
    dot.className = "sim-dot";
    dot.setAttribute("aria-hidden", "true");
    button.append(dot, document.createTextNode(item.label));
    button.addEventListener("click", () => launch(button, item));
    box.appendChild(button);
  }
})();
