/* Tools page: IP lookup and payload scan. Results are drawn with textContent only,
 * because the payload the user types is exactly the kind of text that is not safe to
 * put into innerHTML.
 */
(() => {
  "use strict";

  const token = document.querySelector('meta[name="csrf-token"]').content;
  const $ = (id) => document.getElementById(id);

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function row(label, value) {
    const wrap = el("div", "kv");
    wrap.append(el("dt", "", label), el("dd", "", value));
    return wrap;
  }

  function show(box, ...children) {
    box.replaceChildren(...children);
    box.hidden = false;
  }

  async function getJson(url, options) {
    const res = await fetch(url, options);
    if (res.status === 401) {
      window.location.assign("/login");
      throw new Error("signed out");
    }
    return { ok: res.ok, data: await res.json() };
  }

  // ------------------------------------------------------------ IP lookup
  const ipBox = $("ip-result");

  async function lookup(ip) {
    if (!ip.trim()) {
      show(ipBox, el("p", "verdict bad", "Enter an IPv4 address."));
      return;
    }
    const { ok, data } = await getJson(`/api/tools/ip?ip=${encodeURIComponent(ip)}`);
    if (!ok) {
      show(ipBox, el("p", "verdict bad", data.error));
      return;
    }
    const verdict = el("p", data.listed ? "verdict bad" : "verdict good",
      data.listed ? `${data.ip} is blacklisted` : `${data.ip} is not blacklisted`);
    const list = el("dl", "kvs");
    list.append(row("Why", data.reason), row("Answered by", data.structure), row("Cost", data.cost));
    show(ipBox, verdict, list);
  }

  $("ip-form").addEventListener("submit", (event) => {
    event.preventDefault();
    lookup($("ip-input").value).catch(() => {});
  });

  // ------------------------------------------------------------ payload scan
  const scanBox = $("scan-result");

  function highlighted(text, matches) {
    // Merge overlapping matches so the highlight does not cut a word in half.
    const spans = [];
    for (const m of matches) {
      const last = spans[spans.length - 1];
      if (last && m.start <= last.end) last.end = Math.max(last.end, m.end);
      else spans.push({ start: m.start, end: m.end });
    }
    const pre = el("pre", "payload");
    let at = 0;
    for (const s of spans) {
      pre.append(document.createTextNode(text.slice(at, s.start)));
      pre.append(el("mark", "", text.slice(s.start, s.end)));
      at = s.end;
    }
    pre.append(document.createTextNode(text.slice(at)));
    return pre;
  }

  async function scan(text) {
    if (!text.trim()) {
      show(scanBox, el("p", "verdict bad", "Type or paste something to scan."));
      return;
    }
    const { ok, data } = await getJson("/api/tools/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": token },
      body: JSON.stringify({ payload: text }),
    });
    if (!ok) {
      show(scanBox, el("p", "verdict bad", data.error));
      return;
    }
    const names = [...new Set(data.matches.map((m) => m.signature))];
    const verdict = el("p", data.clean ? "verdict good" : "verdict bad",
      data.clean
        ? `No signatures found among ${data.signatures}`
        : `${names.length} signature${names.length === 1 ? "" : "s"} found`);
    const list = el("dl", "kvs");
    if (!data.clean) list.append(row("Matched", names.map((n) => `"${n}"`).join(", ")));
    list.append(row("Answered by", data.structure), row("Cost", data.cost));
    show(scanBox, verdict, highlighted(text, data.matches), list);
  }

  $("scan-form").addEventListener("submit", (event) => {
    event.preventDefault();
    scan($("scan-input").value).catch(() => {});
  });

  // ------------------------------------------------------------ examples
  for (const chip of document.querySelectorAll("[data-ip]")) {
    chip.addEventListener("click", () => {
      $("ip-input").value = chip.dataset.ip;
      lookup(chip.dataset.ip).catch(() => {});
    });
  }
  for (const chip of document.querySelectorAll("[data-payload]")) {
    chip.addEventListener("click", () => {
      $("scan-input").value = chip.dataset.payload;
      scan(chip.dataset.payload).catch(() => {});
    });
  }

  // ------------------------------------------------------------ blacklist
  getJson("/api/tools/blacklist")
    .then(({ data }) => {
      const body = $("bl-body");
      body.replaceChildren(
        el("span", "", `Single addresses (hash table): ${data.ips.join(", ")}`),
        document.createElement("br"),
        el("span", "", `Networks (trie): ${data.subnets.join(", ")}`),
      );
    })
    .catch(() => { $("bl-body").textContent = "Could not load the list."; });
})();
