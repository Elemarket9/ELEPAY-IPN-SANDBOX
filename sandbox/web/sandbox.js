"use strict";

let gatewayBase = "https://localhost:19443";
let activeParticipant = "BANK-ALPHA";
let currentLang = "curl";

const COLLECTIONS = [
  {
    group: "Live Interoperability & Payments",
    items: [
      {
        id: "send-payment", method: "POST", path: "/sandbox-api/v1/payments/interbank", opCode: "pacs.008+pacs.002", live: true, isoForm: true, showPayee: true,
        name: "Bank → Mobile Money Instant Payment",
        desc: "Runs the full live protocol: Confirmation of Payee (CoP), signed ISO 20022 pacs.008 credit transfer, receiver pacs.002 acceptance, real balance movement, and Scheme-Authority settlement proof verification."
      },
      {
        id: "send-ghana-card", method: "POST", path: "/sandbox-api/v1/payments/ghana-card", opCode: "pacs.008+IVSP", live: true, isoForm: true, showPayee: true, showGhanaCard: true,
        name: "Ghana Card Biometric Branch Payment",
        desc: "Signs a real NIA IVSP (IVSP-SANDBOX) Ghana Card biometric IdentityAttestation and settles a branch payment end-to-end with cryptographic proof."
      },
      {
        id: "test-unsigned-branch", method: "POST", path: "/sandbox-api/v1/security/unsigned-branch", opCode: "security.negative", live: true, isoForm: true, showPayee: true, showGhanaCard: true,
        name: "Security Test: Unsigned Ghana Card Claim",
        desc: "Adversarial test: submits a BRANCH Ghana Card payment without an IVSP signature and proves the switch rejects it (branch_identity_verification_required) before any funds move."
      }
    ]
  },
  {
    group: "ISO 8583 ↔ ISO 20022 Bridge (Live)",
    items: [
      {
        id: "translate-8583", method: "POST", path: "/sandbox-api/v1/iso8583/translate", opCode: "iso8583.translate", live: true, isoForm: true,
        name: "Translate ISO 8583 0200 → pacs.008 XML",
        desc: "Builds a real ASCII-bitmap ISO 8583 0200 financial request and translates it in real time into an XSD-verified ISO 20022 pacs.008.001.08 XML document."
      }
    ]
  },
  {
    group: "Account & Switch Reads (Live)",
    items: [
      {
        id: "liquidity", method: "GET", path: "/sandbox-api/v1/liquidity", opCode: "ipn.liquidity", live: true,
        name: "Get Settlement Liquidity",
        desc: "Returns the participant's real-time available and reserved GHS settlement balance, signed by the switch with ML-DSA-65 + ECDSA P-256."
      },
      {
        id: "directory", method: "GET", path: "/sandbox-api/v1/participants", opCode: "ipn.directory.list", live: true,
        name: "List Verified Institutions",
        desc: "Returns all active financial institutions connected to the switch (commercial banks, mobile money operators, savings & loans)."
      },
      {
        id: "events", method: "GET", path: "/sandbox-api/v1/events", opCode: "ipn.events", live: true,
        name: "Fetch Participant Event Stream",
        desc: "Cursor-paginated stream of settlement events, incoming credits, and decisions for this participant."
      },
      {
        id: "risk", method: "GET", path: "/sandbox-api/v1/risk/customer-alerts", opCode: "ipn.customer.alerts", live: true,
        name: "Customer Risk Alerts",
        desc: "Lists transactions held for customer fraud review or flood-policy verification."
      },
      {
        id: "alerts", method: "GET", path: "/sandbox-api/v1/liquidity/alerts", opCode: "ipn.liquidity.alerts", live: true,
        name: "Liquidity Threshold Alerts",
        desc: "Returns low-liquidity warning events recorded for this participant."
      }
    ]
  }
];

let selectedItem = COLLECTIONS[0].items[0];

function formatGhs(raw) {
  if (typeof raw !== "string" || !/^\d+(?:\.\d+)?$/.test(raw)) return String(raw ?? "—");
  const [whole, frac = "0000"] = raw.split(".");
  return `${whole.replace(/\B(?=(\d{3})+(?!\d))/g, ",")}.${frac.padEnd(4, "0").slice(0, 4)} GHS`;
}

function sumCents4(list) {
  let total = 0n;
  for (const item of list) {
    if (typeof item !== "string" || !/^\d+(?:\.\d{1,4})?$/.test(item)) continue;
    const [w, f = ""] = item.split(".");
    total += BigInt(w) * 10000n + BigInt(f.padEnd(4, "0").slice(0, 4));
  }
  return `${total / 10000n}.${(total % 10000n).toString().padStart(4, "0")}`;
}

function cell(text, cls) {
  const td = document.createElement("td");
  if (cls) td.className = cls;
  td.textContent = text;
  return td;
}

let sandboxApiKey = "<YOUR_SANDBOX_API_KEY>";

function formPayload(item) {
  const base = {
    sender: document.getElementById("f-sender")?.value || activeParticipant,
    receiver: document.getElementById("f-receiver")?.value || "WALLET-GAMMA",
    amount: document.getElementById("f-amount")?.value || "100.00",
    debtorAccount: document.getElementById("f-from")?.value || "ACCT001",
    creditorAccount: document.getElementById("f-to")?.value || "233240000001"
  };
  if (item.showPayee) base.beneficiaryName = document.getElementById("f-payee")?.value || "Kofi Boateng";
  if (item.showGhanaCard) base.ghanaCardId = document.getElementById("f-ghana-card")?.value || "GHA-000000001-0";
  return base;
}

function snippetFor(item, lang) {
  const url = `${location.origin}${item.path}`;
  if (item.method === "POST") {
    const body = JSON.stringify(formPayload(item));
    if (lang === "curl") return `curl -sS -X POST "${url}" \\\n  -H "X-Sandbox-Api-Key: ${sandboxApiKey}" \\\n  -H "Content-Type: application/json" \\\n  -d '${body}'`;
    if (lang === "node") return `const res = await fetch("${url}", {\n  method: "POST",\n  headers: { "X-Sandbox-Api-Key": "${sandboxApiKey}", "Content-Type": "application/json" },\n  body: JSON.stringify(${body})\n});\nconsole.log(await res.json());`;
    if (lang === "python") return `import requests\nr = requests.post("${url}", headers={"X-Sandbox-Api-Key": "${sandboxApiKey}"}, json=${body})\nprint(r.status_code, r.json())`;
    return `HttpRequest req = HttpRequest.newBuilder(URI.create("${url}"))\n    .header("X-Sandbox-Api-Key", "${sandboxApiKey}")\n    .header("Content-Type", "application/json")\n    .POST(HttpRequest.BodyPublishers.ofString(${JSON.stringify(body)})).build();`;
  }
  if (lang === "curl") return `curl -sS "${url}" \\\n  -H "X-Sandbox-Api-Key: ${sandboxApiKey}"`;
  if (lang === "node") return `const res = await fetch("${url}", {\n  headers: { "X-Sandbox-Api-Key": "${sandboxApiKey}" }\n});\nconsole.log(await res.json());`;
  if (lang === "python") return `import requests\nr = requests.get("${url}", headers={"X-Sandbox-Api-Key": "${sandboxApiKey}"})\nprint(r.status_code, r.json())`;
  return `HttpRequest req = HttpRequest.newBuilder(URI.create("${url}"))\n    .header("X-Sandbox-Api-Key", "${sandboxApiKey}")\n    .GET().build();`;
}

function renderSidebar() {
  const sidebar = document.getElementById("api-sidebar");
  sidebar.replaceChildren();
  for (const col of COLLECTIONS) {
    const wrap = document.createElement("div");
    const title = document.createElement("div");
    title.className = "api-group-title";
    title.textContent = col.group;
    wrap.append(title);
    for (const item of col.items) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "api-item" + (item.id === selectedItem.id ? " active" : "");
      const tag = document.createElement("span");
      tag.className = `method-tag ${item.method}`;
      tag.textContent = item.method;
      const label = document.createElement("span");
      label.textContent = item.name;
      btn.append(tag, label);
      btn.addEventListener("click", () => {
        selectedItem = item;
        renderSidebar();
        renderPanel();
      });
      wrap.append(btn);
    }
    sidebar.append(wrap);
  }
}

function renderPanel() {
  const methodEl = document.getElementById("api-method");
  methodEl.textContent = selectedItem.method;
  methodEl.className = `method-badge ${selectedItem.method}`;
  document.getElementById("api-path").textContent = selectedItem.path;
  document.getElementById("api-name").textContent = selectedItem.name;
  document.getElementById("api-desc").textContent = selectedItem.desc;

  const pill = document.getElementById("api-live-pill");
  const sendBtn = document.getElementById("btn-send");
  const meta = document.getElementById("try-meta");
  const isoForm = document.getElementById("iso-form");
  const respBox = document.getElementById("response-box");

  respBox.hidden = true;
  isoForm.hidden = !selectedItem.isoForm;
  document.getElementById("lbl-payee").hidden = !selectedItem.showPayee;
  document.getElementById("lbl-ghana-card").hidden = !selectedItem.showGhanaCard;

  if (selectedItem.live) {
    pill.textContent = "LIVE TRY-IT";
    pill.className = "live-pill";
    sendBtn.hidden = false;
    sendBtn.disabled = false;
    meta.textContent = selectedItem.id === "translate-8583"
      ? "Runs real Iso8583Translator + XSD validation on the switch"
      : selectedItem.isoForm
        ? "Executes real end-to-end mTLS + ML-DSA-65/P-256 settlement on the live switch"
        : `Executes live signed mTLS call as ${activeParticipant}`;
  } else {
    pill.textContent = "DIRECT mTLS REFERENCE";
    pill.className = "live-pill ref";
    sendBtn.hidden = true;
    meta.textContent = "Requires direct participant mTLS keystore + ML-DSA-65/P-256 signing";
  }
  renderSnippet();
}

function renderSnippet() {
  document.getElementById("code-snippet").textContent = snippetFor(selectedItem, currentLang);
}

async function sendLiveRequest() {
  const sendBtn = document.getElementById("btn-send");
  const respBox = document.getElementById("response-box");
  const respStatus = document.getElementById("resp-status");
  const respVerify = document.getElementById("resp-verify");
  const respBody = document.getElementById("resp-body");

  sendBtn.disabled = true;
  sendBtn.textContent = "Running on live switch…";
  try {
    const payload = selectedItem.isoForm
      ? { operation: selectedItem.id, ...formPayload(selectedItem) }
      : { operation: selectedItem.id };

    const res = await fetch("/api/sandbox/try", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    respBox.hidden = false;
    respStatus.textContent = `HTTP ${res.status} · ${data.elapsedMs ?? 0} ms`;
    if (selectedItem.id === "translate-8583" && data.iso20022Xml) {
      respVerify.textContent = `XSD-Verified ${data.iso20022Version}`;
      respBody.textContent = `/* ISO 8583 Wire Frame */\n${data.iso8583Wire}\n\n/* Generated ISO 20022 pacs.008 XML */\n${data.iso20022Xml}`;
    } else {
      const resp = data.response ?? data;
      const refId = resp?.uetr || resp?.transferId || data?.uetr || data?.transferId || "";
      const finalState = resp?.clearingStatus || resp?.verdict || resp?.finalStatus || resp?.status || data?.finalStatus || data?.status || "";
      const parts = [`HTTP ${res.status}`];
      if (finalState) parts.push(String(finalState));
      if (refId) parts.push(`Ref: ${refId}`);
      parts.push(`${data.elapsedMs ?? 0} ms`);
      respStatus.textContent = parts.join(" · ");
      respVerify.textContent = data.verifiedBy ? `${data.transport} · ${data.verifiedBy} Verified` : "";
      respBody.textContent = JSON.stringify(resp, null, 2);
      if (selectedItem.id === "send-payment" || selectedItem.id === "send-ghana-card" || selectedItem.id === "test-unsigned-branch") {
        loadSandboxInfo(true);
      }
    }
  } catch (err) {
    respBox.hidden = false;
    respStatus.textContent = "Request failed";
    respVerify.textContent = "";
    respBody.textContent = String(err);
  } finally {
    sendBtn.disabled = false;
    sendBtn.textContent = "Send Live Request";
  }
}

async function loadSandboxInfo(preserveResponse = false) {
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
    if (data.activePortalParticipant) activeParticipant = data.activePortalParticipant;
    if (participants[0]?.gatewayUrl) gatewayBase = participants[0].gatewayUrl;

    dot.classList.add("live");
    label.textContent = "Sandbox Switch Online";
    const formattedTotal = formatGhs(sumCents4(participants.map(p => p.initialLiquidityGhs)));
    totalEl.textContent = formattedTotal;
    heroTotalEl.textContent = formattedTotal;
    countEl.textContent = String(participants.length);

    tbody.replaceChildren();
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
    if (!preserveResponse) {
      renderPanel();
    } else {
      renderSnippet();
    }
  } catch {
    label.textContent = "Switch status unavailable";
  }
}

document.getElementById("btn-send").addEventListener("click", sendLiveRequest);
document.getElementById("code-tabs").addEventListener("click", e => {
  const btn = e.target.closest("button[data-lang]");
  if (!btn) return;
  currentLang = btn.dataset.lang;
  for (const t of document.querySelectorAll("#code-tabs .tab")) t.classList.toggle("active", t === btn);
  renderSnippet();
});
document.getElementById("btn-copy").addEventListener("click", async () => {
  const btn = document.getElementById("btn-copy");
  try {
    await navigator.clipboard.writeText(document.getElementById("code-snippet").textContent);
    btn.textContent = "Copied!";
    setTimeout(() => { btn.textContent = "Copy snippet"; }, 1500);
  } catch {
    btn.textContent = "Select & copy";
  }
});
for (const id of ["f-sender", "f-receiver", "f-amount", "f-from", "f-to", "f-payee", "f-ghana-card"]) {
  document.getElementById(id).addEventListener("input", renderSnippet);
}

document.getElementById("btn-gen-key").addEventListener("click", async () => {
  const btn = document.getElementById("btn-gen-key");
  const val = document.getElementById("apikey-value");
  const copyBtn = document.getElementById("btn-copy-key");
  const portalBtn = document.getElementById("btn-open-portal");
  const hint = document.getElementById("apikey-hint");
  btn.disabled = true;
  btn.textContent = "Generating…";
  try {
    const res = await fetch("/api/sandbox/keys", { method: "POST" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    sandboxApiKey = data.apiKey;
    val.textContent = data.apiKey;
    val.hidden = false;
    copyBtn.hidden = false;
    portalBtn.hidden = false;
    hint.textContent = "Active sandbox key generated! All code snippets below are filled, and Institutional Portal access is unlocked.";
    renderSnippet();
  } catch (err) {
    hint.textContent = "Could not generate key: " + String(err);
  } finally {
    btn.disabled = false;
    btn.textContent = "Regenerate Key";
  }
});
document.getElementById("btn-open-portal").addEventListener("click", async () => {
  const res = await fetch("/api/sandbox/portal-session", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ apiKey: sandboxApiKey })
  });
  if (res.ok) location.href = "/portal";
});
document.getElementById("btn-copy-key").addEventListener("click", async () => {
  const btn = document.getElementById("btn-copy-key");
  try {
    await navigator.clipboard.writeText(sandboxApiKey);
    btn.textContent = "Copied!";
    setTimeout(() => { btn.textContent = "Copy Key"; }, 1500);
  } catch {
    btn.textContent = "Select & copy";
  }
});

renderSidebar();
renderPanel();
loadSandboxInfo();
