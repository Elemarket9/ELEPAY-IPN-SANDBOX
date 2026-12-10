"use strict";

function formatGhs(raw) {
  if (typeof raw !== "string" || !/^\d+(?:\.\d+)?$/.test(raw)) return String(raw ?? "—");
  const [whole, frac = "0000"] = raw.split(".");
  const grouped = whole.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  return `${grouped}.${frac.padEnd(4, "0").slice(0, 4)} GHS`;
}

function sumCents4(list) {
  let total = 0n;
  for (const item of list) {
    if (typeof item !== "string" || !/^\d+(?:\.\d{1,4})?$/.test(item)) continue;
    const [w, f = ""] = item.split(".");
    total += BigInt(w) * 10000n + BigInt(f.padEnd(4, "0").slice(0, 4));
  }
  const w = total / 10000n;
  const f = (total % 10000n).toString().padStart(4, "0");
  return `${w}.${f}`;
}

function cell(text, cls) {
  const td = document.createElement("td");
  if (cls) td.className = cls;
  td.textContent = text;
  return td;
}

async function loadSandboxInfo() {
  const dot = document.getElementById("status-dot");
  const label = document.getElementById("status-label");
  const totalEl = document.getElementById("metric-total");
  const heroTotalEl = document.getElementById("hero-total");
  const countEl = document.getElementById("metric-count");
  const tbody = document.getElementById("institutions-body");

  try {
    const res = await fetch("/api/sandbox/info", { cache: "no-store" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const participants = Array.isArray(data.participants) ? data.participants : [];

    dot.classList.add("live");
    label.textContent = "Sandbox Switch Online";
    const totalRaw = sumCents4(participants.map(p => p.initialLiquidityGhs));
    const formattedTotal = formatGhs(totalRaw);
    totalEl.textContent = formattedTotal;
    heroTotalEl.textContent = formattedTotal;
    countEl.textContent = String(participants.length);

    tbody.replaceChildren();
    if (participants.length === 0) {
      const tr = document.createElement("tr");
      const td = cell("No participants configured.", "muted");
      td.colSpan = 5;
      tr.append(td);
      tbody.append(tr);
      return;
    }

    for (const p of participants) {
      const tr = document.createElement("tr");
      tr.append(
        cell(p.id || "—", "mono"),
        cell(p.type || "—"),
        cell(p.name || "—"),
        cell(p.gatewayUrl || "—", "mono"),
        cell(formatGhs(p.initialLiquidityGhs), "mono")
      );
      tbody.append(tr);
    }
  } catch {
    label.textContent = "Switch status unavailable";
    tbody.replaceChildren();
    const tr = document.createElement("tr");
    const td = cell("Unable to load live sandbox directory.", "muted");
    td.colSpan = 5;
    tr.append(td);
    tbody.append(tr);
  }
}

loadSandboxInfo();
