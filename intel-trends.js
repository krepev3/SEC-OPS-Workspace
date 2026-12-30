"use strict";

(() => {
  const section = document.querySelector("[data-intel-trends]");
  if (!section) return;
  const find = (name) => section.querySelector(`[data-trend-${name}]`);
  const series = [
    {key: "low", label: "Low", color: "#79d6aa"},
    {key: "medium", label: "Medium", color: "#e5c56b"},
    {key: "high", label: "High", color: "#f1a363"},
    {key: "critical", label: "Critical", color: "#ff8796"},
    {key: "kev", label: "CISA KEV", color: "#b9a0fa"}
  ];
  const visible = new Set(series.map((item) => item.key));
  const labels = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const number = new Intl.NumberFormat("en-GB");
  const date = new Intl.DateTimeFormat("en-GB", {timeZone: "Asia/Kuala_Lumpur", dateStyle: "medium", timeStyle: "short", hour12: false});
  const monthName = new Intl.DateTimeFormat("en-GB", {timeZone: "Asia/Kuala_Lumpur", month: "long", year: "numeric"});
  const stamp = (value) => value ? date.format(new Date(value)) + " MYT" : "Not yet collected";
  const monthLabel = (value) => monthName.format(new Date(value + "-01T12:00:00+08:00"));
  const localMonth = () => {
    const parts = Object.fromEntries(new Intl.DateTimeFormat("en-GB", {timeZone: "Asia/Kuala_Lumpur", year: "numeric", month: "2-digit"}).formatToParts(new Date()).map((part) => [part.type, part.value]));
    return parts.year + "-" + parts.month;
  };
  let payload = null, selectedYear = "", selectedMonth = 0, busy = false, pending = false, failed = false, timer;
  let touchTooltip = false;
  const text = (tag, value, className = "") => { const element = document.createElement(tag); element.textContent = value; element.className = className; return element; };
  const svg = (tag, attributes, value) => {
    const element = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [key, content] of Object.entries(attributes)) element.setAttribute(key, String(content));
    if (value !== undefined) element.textContent = value;
    return element;
  };
  const count = (value) => Number.isInteger(value) && value >= 0 ? number.format(value) : "—";
  const status = (point, key) => point.future ? "Future month" : failed ? "Cached portal response" : key === "kev" ? point.kev.state : point.nvd.state;

  function renderDetails() {
    const point = payload?.months[selectedMonth];
    if (!point) return;
    find("detail-title").textContent = monthLabel(point.month) + (point.monthToDate ? " · Month to date" : point.future ? " · Future month" : "");
    find("detail-values").replaceChildren(...series.map((item) => {
      const card = text("div", "", "trend-reading");
      card.style.setProperty("--series-color", item.color);
      card.append(text("span", item.label), text("strong", count(point.values[item.key])), text("small", status(point, item.key)));
      return card;
    }));
    find("detail-coverage").replaceChildren(
      text("p", `NVD: ${point.future ? "Future month" : `${status(point, "critical")} · collected ${stamp(point.nvd.fetchedAt)}${point.nvd.through ? ` · publication coverage through ${stamp(point.nvd.through)}` : ""}`}`),
      text("p", `CISA KEV: ${point.future ? "Future month" : `${status(point, "kev")} · collected ${stamp(point.kev.fetchedAt)}`}`),
      text("p", `Not plotted: ${count(point.nvd.unscored)} unscored / CVSS v2-only CVEs; ${count(point.nvd.none)} CVSS 0.0 CVEs. Missing counts remain unconfirmed.`),
      ...(point.nvd.messages || []).map((message) => text("p", message)));
    for (const [index, button] of [...find("months").children].entries()) button.setAttribute("aria-pressed", String(index === selectedMonth));
  }

  function renderChart() {
    const chart = find("chart");
    const width = Math.max(260, chart.parentElement.clientWidth - 2 || 960), height = width < 620 ? 300 : 330;
    chart.setAttribute("viewBox", `0 0 ${width} ${height}`);
    chart.replaceChildren(svg("title", {id: "trend-chart-title"}, `${payload?.year || selectedYear || localMonth().slice(0, 4)} monthly vulnerability trends`),
      svg("desc", {id: "trend-chart-description"}, "Monthly counts for Low, Medium, High and Critical CVEs by NVD publication date, plus CISA KEV additions. Gaps represent unknown or future data. Choose a month below for counts and source coverage."));
    const points = payload?.months || [];
    const values = points.flatMap((point) => series.filter((item) => visible.has(item.key)).map((item) => point.values[item.key])).filter((value) => Number.isInteger(value) && value >= 0);
    const maximum = Math.max(1, ...values);
    const unit = 10 ** Math.floor(Math.log10(maximum / 4));
    const fraction = maximum / 4 / unit;
    const step = (fraction <= 1 ? 1 : fraction <= 2 ? 2 : fraction <= 5 ? 5 : 10) * unit;
    const top = step * 4;
    const x = (index) => 58 + index * (width - 76) / 11;
    const y = (value) => height - 44 - value / top * (height - 80);
    for (let tick = 0; tick <= 4; tick++) {
      const value = top * tick / 4;
      chart.append(svg("line", {x1: 58, x2: width - 18, y1: y(value), y2: y(value), class: "trend-grid"}),
        svg("text", {x: 49, y: y(value) + 4, "text-anchor": "end", class: "trend-axis"}, number.format(value)));
    }
    labels.forEach((label, index) => { if (width >= 620 || index % 2 === 0) chart.append(svg("text", {x: x(index), y: height - 15, "text-anchor": "middle", class: "trend-axis"}, label)); });
    chart.append(svg("text", {x: 58, y: 16, class: "trend-axis"}, "Monthly count · all products"));
    if (points.length) chart.append(svg("line", {x1: x(selectedMonth), x2: x(selectedMonth), y1: 30, y2: height - 44, class: "trend-selection"}));
    for (const item of series) {
      if (!visible.has(item.key)) continue;
      let path = "", connected = false;
      points.forEach((point, index) => {
        const value = point.values[item.key];
        if (!Number.isInteger(value) || value < 0) { connected = false; return; }
        path += `${connected ? "L" : "M"}${x(index)},${y(value)} `; connected = true;
      });
      if (path) chart.append(svg("path", {d: path, stroke: item.color, class: "trend-line"}));
      points.forEach((point, index) => {
        const value = point.values[item.key];
        if (!Number.isInteger(value) || value < 0) return;
        const provisional = point.monthToDate || !["ready", "partial"].includes(status(point, item.key));
        const dot = svg("circle", {cx: x(index), cy: y(value), r: index === selectedMonth ? 5 : 3.5, fill: provisional ? "#101a21" : item.color, stroke: item.color, "stroke-width": 2});
        dot.append(svg("title", {}, `${monthLabel(point.month)} · ${item.label}: ${count(value)} · ${status(point, item.key)}${point.monthToDate ? " · Month to date" : ""}`));
        chart.append(dot);
      });
    }
    if (!values.length) {
      chart.append(svg("text", {x: width / 2 + 15, y: height / 2, "text-anchor": "middle", class: "trend-empty"}, visible.size ? "Collecting yearly history" : "Select a trend line"));
      chart.append(svg("text", {x: width / 2 + 15, y: height / 2 + 22, "text-anchor": "middle", class: "trend-axis"}, "Unknown months stay blank"));
    }
  }

  function selectMonth(index) {
    const next = Math.max(0, Math.min(11, index));
    if (next === selectedMonth && find("detail-title").textContent) return;
    selectedMonth = next; renderChart(); renderDetails();
  }

  function pointerMonth(event) {
    const bounds = find("chart").getBoundingClientRect(), width = find("chart").viewBox.baseVal.width;
    return Math.round(((event.clientX - bounds.left) / bounds.width * width - 58) / (width - 76) * 11);
  }

  function tooltip(event) {
    const tip = find("tooltip"), point = payload?.months[selectedMonth];
    if (!point) { tip.hidden = true; return; }
    touchTooltip = event.pointerType === "touch";
    const cached = failed || point.nvd.state === "stale" || point.kev.state === "stale";
    tip.replaceChildren(text("strong", monthLabel(point.month) + (point.monthToDate ? " · MTD" : "") + (cached ? " · Cached" : "")), ...series.map((item) => {
      const line = text("div", "", "trend-tooltip__line");
      line.style.setProperty("--series-color", item.color); line.append(text("span", item.label), text("b", count(point.values[item.key]))); return line;
    }));
    const bounds = find("chart").getBoundingClientRect();
    tip.hidden = false;
    tip.style.left = Math.max(8, Math.min(event.clientX - bounds.left + 14, bounds.width - 190)) + "px";
    tip.style.top = Math.max(8, Math.min(event.clientY - bounds.top + 14, bounds.height - tip.offsetHeight - 8)) + "px";
  }

  function render() {
    if (!payload) return;
    find("year").replaceChildren(new Option(`Current year · ${payload.currentYear}`, ""), ...payload.years.map((year) => new Option(String(year), String(year))));
    find("year").value = selectedYear;
    find("year-label").textContent = String(payload.year);
    const progress = payload.progress;
    find("status").textContent = failed ? "Trend update failed · cached readings are shown · retrying shortly" : payload.retryAfter ? `NVD collection is waiting to retry · ${payload.retryAfter}s · ${progress.collectedMonths} of ${progress.availableMonths} elapsed months collected` : payload.updating ? `Collecting yearly history · ${progress.collectedMonths} of ${progress.availableMonths} elapsed months collected${payload.active ? ` · ${monthLabel(payload.active.month)} · ${number.format(payload.active.records)} records read` : ""}` : `${progress.collectedMonths} of ${progress.availableMonths} elapsed months collected · Checked ${stamp(payload.checkedAt)}`;
    find("status").dataset.state = failed || payload.retryAfter || progress.collectedMonths < progress.availableMonths ? "partial" : "ready";
    find("notes").replaceChildren(...payload.notes.map((note) => text("p", note)));
    find("table").replaceChildren(...payload.months.map((point) => {
      const row = document.createElement("tr");
      row.append(text("th", monthLabel(point.month) + (point.monthToDate ? " · MTD" : "")));
      row.firstChild.scope = "row";
      for (const item of series) row.append(text("td", count(point.values[item.key])));
      row.append(text("td", count(point.nvd.unscored)), text("td", count(point.nvd.none)), text("td", `${status(point, "critical")} / KEV ${status(point, "kev")}`));
      return row;
    }));
    renderChart(); renderDetails();
  }

  async function load(force = false) {
    if (document.hidden) return;
    if (busy) { pending = true; return; }
    busy = true; clearTimeout(timer); find("refresh").disabled = true;
    const requested = selectedYear;
    const parameters = new URLSearchParams(); if (requested) parameters.set("year", requested); if (force) parameters.set("refresh", "1");
    const controller = new AbortController(); const timeout = setTimeout(() => controller.abort(), 10000);
    try {
      const response = await fetch(`/api/intelligence-trends?${parameters}`, {cache: "no-store", credentials: "same-origin", signal: controller.signal});
      if (!response.ok) throw new Error("Yearly history unavailable");
      const incoming = await response.json();
      const validCount = (value) => value === null || Number.isSafeInteger(value) && value >= 0;
      if (!Number.isInteger(incoming.year) || !Array.isArray(incoming.months) || incoming.months.length !== 12 || !Array.isArray(incoming.years) || !Array.isArray(incoming.notes) || !incoming.progress || !incoming.months.every((point, index) => point.month === `${incoming.year}-${String(index + 1).padStart(2, "0")}` && point.values && point.nvd && point.kev && series.every((item) => validCount(point.values[item.key])) && validCount(point.nvd.unscored) && validCount(point.nvd.none))) throw new Error("Invalid yearly history");
      if (requested !== selectedYear) { pending = true; return; }
      if (payload?.year !== incoming.year) selectedMonth = incoming.year === incoming.currentYear ? Number(incoming.currentMonth.slice(5)) - 1 : 11;
      payload = incoming; failed = false; render();
    } catch {
      if (requested !== selectedYear) { pending = true; return; }
      failed = true;
      if (payload?.year === Number(requested || localMonth().slice(0, 4))) render();
      else {
        payload = null; find("status").textContent = "Yearly sources unavailable · Refresh chart to retry. Missing months are not zero.";
        find("status").dataset.state = "partial"; find("detail-values").replaceChildren(); find("detail-coverage").replaceChildren(); find("detail-title").textContent = "No source counts available"; find("table").replaceChildren(); renderChart();
      }
    } finally {
      clearTimeout(timeout); busy = false; find("refresh").disabled = false;
      if (pending) { pending = false; void load(); }
      else if (!document.hidden) timer = setTimeout(load, failed || payload?.updating || payload?.progress.collectedMonths < payload?.progress.availableMonths ? 10000 : 300000);
    }
  }

  series.forEach((item) => {
    const label = text("label", "", "trend-legend-item"); label.style.setProperty("--series-color", item.color);
    const input = document.createElement("input"); input.type = "checkbox"; input.checked = true; input.value = item.key;
    input.addEventListener("change", () => { if (input.checked) visible.add(item.key); else visible.delete(item.key); renderChart(); });
    label.append(input, text("i", ""), text("span", item.label)); label.querySelector("i").setAttribute("aria-hidden", "true"); find("legend").append(label);
  });
  labels.forEach((label, index) => {
    const button = text("button", label); button.type = "button"; button.setAttribute("aria-label", `Show ${label} counts`); button.setAttribute("aria-pressed", "false");
    button.addEventListener("click", () => selectMonth(index)); find("months").append(button);
  });
  find("chart").addEventListener("pointermove", (event) => {
    if (!payload) return;
    selectMonth(pointerMonth(event)); tooltip(event);
  });
  find("chart").addEventListener("pointerdown", (event) => {
    if (!payload) return;
    selectMonth(pointerMonth(event)); tooltip(event);
  });
  find("chart").addEventListener("pointerleave", () => { if (!touchTooltip) find("tooltip").hidden = true; });
  document.addEventListener("pointerdown", (event) => { if (!find("chart").parentElement.contains(event.target)) { touchTooltip = false; find("tooltip").hidden = true; } });
  find("year").addEventListener("change", () => {
    selectedYear = find("year").value; payload = null; find("tooltip").hidden = true;
    find("year-label").textContent = selectedYear || localMonth().slice(0, 4);
    find("detail-values").replaceChildren(); find("detail-coverage").replaceChildren(); find("table").replaceChildren();
    find("detail-title").textContent = "Loading selected year…";
    find("status").textContent = "Loading yearly source counts… Unknown months stay blank.";
    for (const button of find("months").children) button.setAttribute("aria-pressed", "false");
    renderChart(); void load();
  });
  find("refresh").addEventListener("click", () => void load(true));
  document.addEventListener("visibilitychange", () => { clearTimeout(timer); if (!document.hidden) void load(); });
  setInterval(() => { if (payload && localMonth() !== payload.currentMonth) void load(); }, 60000);
  window.addEventListener("resize", () => { find("tooltip").hidden = true; renderChart(); });
  renderChart(); void load();
})();
