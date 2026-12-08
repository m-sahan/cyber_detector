/* Live dashboard. Polls the server once a second; a later step moves this to SSE.
 *
 * Security note: alert text can contain the attacker's own payload. It is therefore
 * always written with textContent, never with innerHTML.
 */
(() => {
  "use strict";

  const catalog = JSON.parse(document.getElementById("catalog").textContent);
  const byKey = Object.fromEntries(catalog.map((c) => [c.key, c]));
  const nf = new Intl.NumberFormat("en-US");
  const SVG_NS = "http://www.w3.org/2000/svg";
  const POLL_MS = 1000;
  const FEED_LIMIT = 30;

  const $ = (id) => document.getElementById(id);
  const alerts = [];
  let lastId = -1;
  let status = null;

  // ------------------------------------------------------------ helpers
  function svg(tag, attrs = {}, text) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function html(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  const pad = (n) => String(n).padStart(2, "0");

  // All times are shown in the viewer's own time zone, so they match the wall clock.
  const timeFmt = new Intl.DateTimeFormat("en-GB", {
    hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
  });
  const dateFmt = new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric", year: "numeric" });
  const zoneName = Intl.DateTimeFormat().resolvedOptions().timeZone || "local time";

  function clock(ts) {
    return timeFmt.format(new Date(ts * 1000));
  }

  function elapsed(sec) {
    return `${Math.floor(sec / 60)}:${pad(Math.floor(sec % 60))}`;
  }

  function meta(type) {
    return byKey[type] || { key: type, label: type, structure: "", color: "#7d939d", shape: "circle" };
  }

  // ------------------------------------------------------------ markers
  // Every type has its own shape, so people who cannot tell the colors apart can still
  // tell the types apart.
  function marker(shape, color, cx, cy, r) {
    const fill = { fill: color, color, class: "tl-mark ring" };
    switch (shape) {
      case "square":
        return svg("rect", { x: cx - r, y: cy - r, width: 2 * r, height: 2 * r, ...fill });
      case "triangle":
        return svg("path", { d: `M${cx} ${cy - r}L${cx + r} ${cy + r * 0.8}L${cx - r} ${cy + r * 0.8}Z`, ...fill });
      case "diamond":
        return svg("path", { d: `M${cx} ${cy - r}L${cx + r} ${cy}L${cx} ${cy + r}L${cx - r} ${cy}Z`, ...fill });
      case "plus":
        return svg("path", {
          d: `M${cx - r} ${cy}H${cx + r}M${cx} ${cy - r}V${cy + r}`,
          stroke: color, color, "stroke-width": 3, "stroke-linecap": "round", fill: "none", class: "tl-mark",
        });
      case "hexagon": {
        const pts = [0, 1, 2, 3, 4, 5].map((i) => {
          const a = (Math.PI / 3) * i;
          return `${(cx + r * Math.cos(a)).toFixed(1)},${(cy + r * Math.sin(a)).toFixed(1)}`;
        });
        return svg("polygon", { points: pts.join(" "), ...fill });
      }
      default:
        return svg("circle", { cx, cy, r, ...fill });
    }
  }

  function markerIcon(type) {
    const m = meta(type);
    const icon = svg("svg", { viewBox: "0 0 16 16", width: 14, height: 14, "aria-hidden": "true" });
    const mark = marker(m.shape, m.color, 8, 8, 6);
    mark.removeAttribute("class"); // the ring is only for the timeline
    icon.appendChild(mark);
    return icon;
  }

  // ------------------------------------------------------------ timeline
  function drawTimeline() {
    const host = $("timeline");
    if (!status) return;
    const width = Math.max(host.clientWidth, 320);
    const labelW = width < 640 ? 150 : 176;
    const right = 18;
    const laneH = 32;
    const top = 26;
    const axisH = 30;
    const height = top + catalog.length * laneH + axisH;
    const plotW = width - labelW - right;
    const span = Math.max(status.end_time - status.start_time, 1e-9);
    const x = (ts) => labelW + Math.min(Math.max((ts - status.start_time) / span, 0), 1) * plotW;

    const root = svg("svg", { viewBox: `0 0 ${width} ${height}`, "aria-hidden": "true" });
    const counts = status.alerts_by_type || {};

    // lanes and labels
    catalog.forEach((c, i) => {
      const cy = top + i * laneH + laneH / 2;
      root.appendChild(svg("line", { x1: labelW, x2: width - right, y1: cy, y2: cy, class: "tl-lane" }));
      root.appendChild(svg("text", { x: 0, y: cy + 4, class: "tl-label" }, c.label));
      root.appendChild(svg("text", { x: labelW - 12, y: cy + 4, class: "tl-count" }, String(counts[c.key] || 0)));
    });

    // time axis
    // pick the smallest tick step that leaves at least 80px between labels
    const steps = [30, 60, 120, 300, 600, 1800];
    const step = steps.find((s) => (s / span) * plotW >= 80) || 3600;
    const axisY = top + catalog.length * laneH + 6;
    for (let t = 0; t <= span; t += step) {
      const tx = labelW + (t / span) * plotW;
      root.appendChild(svg("line", { x1: tx, x2: tx, y1: top - 4, y2: axisY - 2, class: "tl-tick" }));
      root.appendChild(svg("text", { x: tx, y: axisY + 14, class: "tl-axis" }, elapsed(t)));
    }

    // alerts
    const laneIndex = Object.fromEntries(catalog.map((c, i) => [c.key, i]));
    for (const a of alerts) {
      const i = laneIndex[a.type];
      if (i === undefined) continue;
      const m = meta(a.type);
      const g = svg("g", { class: "tl-hit" });
      g.appendChild(marker(m.shape, m.color, x(a.timestamp), top + i * laneH + laneH / 2, 7));
      g.appendChild(svg("title", {}, `${m.label}, ${clock(a.timestamp)}, ${a.src_ip} → ${a.dst_ip}`));
      root.appendChild(g);
    }

    // playhead: where the simulation is right now
    const px = x(status.sim_time);
    root.appendChild(svg("line", { x1: px, x2: px, y1: top - 8, y2: axisY - 2, class: "tl-play" }));
    const anchor = px > width - 70 ? "end" : "start";
    root.appendChild(
      svg("text", { x: px + (anchor === "end" ? -5 : 5), y: top - 11, class: "tl-play-label", "text-anchor": anchor }, clock(status.sim_time)),
    );

    host.replaceChildren(root);
    const summary = catalog.map((c) => `${c.label} ${counts[c.key] || 0}`).join(", ");
    host.setAttribute("aria-label", `Alert timeline. ${alerts.length} alerts: ${summary}`);
  }

  // ------------------------------------------------------------ alert feed
  function severityLabel(s) {
    return s >= 8 ? "High" : s >= 6 ? "Medium" : "Low";
  }

  function pips(severity) {
    const wrap = html("span", "pips");
    for (let i = 1; i <= 10; i++) wrap.appendChild(html("i", i <= severity ? "on" : ""));
    return wrap;
  }

  function drawFeed() {
    const list = $("feed");
    $("feed-empty").hidden = alerts.length > 0;
    const rows = alerts.slice(-FEED_LIMIT).reverse().map((a) => {
      const m = meta(a.type);
      const li = html("li");

      const mark = html("span", "mark");
      mark.appendChild(markerIcon(a.type));

      const body = html("div");
      const head = html("div", "what", m.label);
      // Live alerts come from real requests, so they show the real clock time.
      head.appendChild(html("span", "when", clock(a.live ? a.wall_time : a.timestamp)));
      if (a.live) head.appendChild(html("span", "live-tag", "live"));
      const route = a.src_ip === "*" ? `multiple sources → ${a.dst_ip}` : `${a.src_ip} → ${a.dst_ip}`;
      body.append(head, html("div", "who", route), html("div", "detail", a.detail));
      if (m.structure) {
        const by = html("div", "by", "Caught by ");
        by.appendChild(html("b", "", m.structure));
        body.appendChild(by);
      }

      const sev = html("div", "sev");
      sev.append(pips(a.severity), html("span", "sev-label", `${severityLabel(a.severity)} (${a.severity}/10)`));

      li.append(mark, body, sev);
      return li;
    });
    list.replaceChildren(...rows);
  }

  // ------------------------------------------------------------ table and figures
  function drawTalkers() {
    const rows = status.top_talkers || [];
    const max = Math.max(1, ...rows.map((r) => r.requests));
    $("talkers").replaceChildren(
      ...rows.map((r) => {
        const tr = html("tr");
        const ipCell = html("td", "ip", r.ip);
        if (r.alerted) ipCell.appendChild(html("span", "flag", "alert"));
        const bar = html("span", "bar");
        bar.style.width = `${(r.requests / max) * 100}%`;
        ipCell.appendChild(bar);
        tr.append(ipCell, html("td", "num", nf.format(r.requests)), html("td", "num", nf.format(r.fails)));
        return tr;
      }),
    );
  }

  function drawNow() {
    const now = new Date();
    $("fig-now").textContent = timeFmt.format(now);
    $("fig-now-sub").textContent = `${dateFmt.format(now)} · ${zoneName}`;
  }

  function drawFigures() {
    $("fig-clock").textContent = clock(status.sim_time);
    $("fig-clock-sub").textContent = `${dateFmt.format(new Date(status.sim_time * 1000))} · replay ${nf.format(
      Math.round(status.speed),
    )}×`;
    $("fig-processed").textContent = nf.format(status.processed);
    $("fig-total").textContent = `/ ${nf.format(status.total)}`;
    $("fig-alerts").textContent = nf.format(status.alert_count);
    $("fig-rate").textContent = nf.format(Math.round(status.events_per_sec));
  }

  function setConnection(state, text) {
    $("conn").dataset.state = state;
    $("conn-text").textContent = text;
  }

  // ------------------------------------------------------------ polling loop
  async function getJson(url) {
    const res = await fetch(url, { headers: { Accept: "application/json" } });
    if (res.status === 401) {
      // the session expired or was ended elsewhere: go back to the sign-in page
      window.location.assign("/login");
      throw new Error("signed out");
    }
    if (!res.ok) throw new Error(`${url}: ${res.status}`);
    return res.json();
  }

  async function poll() {
    try {
      status = await getJson("/api/status");
      const fresh = await getJson(`/api/alerts?after=${lastId}`);
      if (fresh.length) {
        alerts.push(...fresh);
        lastId = fresh[fresh.length - 1].id;
        drawFeed();
      }
      drawFigures();
      drawTalkers();
      drawTimeline();
      window.__dashboardReady = true;
      document.dispatchEvent(new Event("dashboard:ready"));
      setConnection(status.finished ? "done" : "live", status.finished ? "Stream complete" : "Live");
    } catch (err) {
      setConnection("offline", "Server unreachable");
    }
    // setTimeout instead of setInterval: a slow response must not overlap the next one
    setTimeout(poll, POLL_MS);
  }

  window.addEventListener("resize", () => status && drawTimeline());
  drawNow();
  setInterval(drawNow, 1000);
  poll();
})();
