"use strict";

let gatewayBase = "https://localhost:19443";
let activeParticipant = "BANK-ALPHA";
let currentLang = "curl";

const COLLECTIONS = [
  {
    group: "Account & Switch Reads (Live)",
    items: [
      {
        id: "liquidity", method: "GET", path: "/v1/liquidity", opCode: "ipn.liquidity", live: true,
        name: "Get Settlement Liquidity",
        desc: "Returns the participant's real-time available and reserved GHS settlement balance, signed by the switch with ML-DSA-65 + ECDSA P-256."
      },
      {
        id: "directory", method: "GET", path: "/v1/participants", opCode: "ipn.directory.list", live: true,
        name: "List Verified Institutions",
        desc: "Returns all active financial institutions connected to the switch (commercial banks, mobile money operators, savings & loans)."
      },
      {
        id: "events", method: "GET", path: "/v1/events", opCode: "ipn.events", live: true,
        name: "Fetch Participant Event Stream",
        desc: "Cursor-paginated stream of settlement events, incoming credits, and decisions for this participant."
      },
      {
        id: "risk", method: "GET", path: "/v1/risk/customer-alerts", opCode: "ipn.customer.alerts", live: true,
        name: "Customer Risk Alerts",
        desc: "Lists transactions held for customer fraud review or flood-policy verification."
      },
      {
        id: "alerts", method: "GET", path: "/v1/liquidity/alerts", opCode: "ipn.liquidity.alerts", live: true,
        name: "Liquidity Threshold Alerts",
        desc: "Returns low-liquidity warning events recorded for this participant."
      }
    ]
  },
  {
    group: "ISO 8583 ↔ ISO 20022 Bridge (Live)",
    items: [
      {
        id: "translate-8583", method: "POST", path: "/api/sandbox/try (0200 → pacs.008)", opCode: "iso8583.translate", live: true, isoForm: true,
        name: "Translate ISO 8583 0200 → ISO 20022 pacs.008",
        desc: "Builds a real ASCII-bitmap ISO 8583 0200 financial request and translates it in real time into an XSD-verified ISO 20022 pacs.008.001.08 XML document."
      }
    ]
  },
  {
    group: "Clearing & Claims Reference",
    items: [
      {
        id: "pacs008", method: "POST", path: "/v1/messages", opCode: "pacs.008", live: false,
        name: "Submit ISO 20022 Credit Transfer",
        desc: "Submits a signed ISO 20022 Business Application Header + pacs.008.001.08 credit transfer over TLS 1.3 mTLS. HTTP 202 indicates transport admission; check /v1/finality for settlement proof."
      },
      {
        id: "cop", method: "POST", path: "/v1/cop/request", opCode: "ipn.cop.request", live: false,
        name: "Confirmation of Payee (Name Enquiry)",
        desc: "Verifies the beneficiary account name at the receiving institution before initiating a credit transfer."
      },
      {
        id: "claims", method: "POST", path: "/v1/claims/credit", opCode: "ipn.claim.credit.submit", live: false,
        name: "Submit Claim Credit or Non-Credit Closure",
        desc: "Records independently attested customer credit (LOCAL_CREDIT_ATTESTED / BENEFICIARY_CREDIT_ATTESTED) or non-credit closure (LOCAL_NONCREDIT_ATTESTED)."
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

function sandboxApiPath(item) {
  return ({
    liquidity: "/sandbox-api/v1/liquidity",
    directory: "/sandbox-api/v1/participants",
    events: "/sandbox-api/v1/events",
    risk: "/sandbox-api/v1/risk/customer-alerts",
    alerts: "/sandbox-api/v1/liquidity/alerts",
    "translate-8583": "/sandbox-api/v1/iso8583/translate"
  })[item.id] || null;
}

function snippetFor(item, lang) {
  const sbxPath = sandboxApiPath(item);
  if (sbxPath) {
    const url = `${location.origin}${sbxPath}`;
    if (item.id === "translate-8583") {
      const body = JSON.stringify({
        sender: document.getElementById("f-sender")?.value || activeParticipant,
        receiver: document.getElementById("f-receiver")?.value || "WALLET-GAMMA",
        amount: document.getElementById("f-amount")?.value || "250.75",
        debtorAccount: document.getElementById("f-from")?.value || "ACCT-001001",
        creditorAccount: document.getElementById("f-to")?.value || "233240000001"
      });
      if (lang === "curl") return `curl -sS -X POST "${url}" \\\n  -H "X-Sandbox-Api-Key: ${sandboxApiKey}" \\\n  -H "Content-Type: application/json" \\\n  -d '${body}'`;
      if (lang === "node") return `const res = await fetch("${url}", {\n  method: "POST",\n  headers: { "X-Sandbox-Api-Key": "${sandboxApiKey}", "Content-Type": "application/json" },\n  body: JSON.stringify(${body})\n});\nconsole.log(await res.json());`;
      if (lang === "python") return `import requests\nr = requests.post("${url}", headers={"X-Sandbox-Api-Key": "${sandboxApiKey}"}, json=${body})\nprint(r.json()["iso20022Xml"])`;
      return `HttpRequest req = HttpRequest.newBuilder(URI.create("${url}"))\n    .header("X-Sandbox-Api-Key", "${sandboxApiKey}")\n    .header("Content-Type", "application/json")\n    .POST(HttpRequest.BodyPublishers.ofString(${JSON.stringify(body)})).build();`;
    }
    if (lang === "curl") return `curl -sS "${url}" \\\n  -H "X-Sandbox-Api-Key: ${sandboxApiKey}"`;
    if (lang === "node") return `const res = await fetch("${url}", {\n  headers: { "X-Sandbox-Api-Key": "${sandboxApiKey}" }\n});\nconsole.log(await res.json());`;
    if (lang === "python") return `import requests\nr = requests.get("${url}", headers={"X-Sandbox-Api-Key": "${sandboxApiKey}"})\nprint(r.status_code, r.json())`;
    return `HttpRequest req = HttpRequest.newBuilder(URI.create("${url}"))\n    .header("X-Sandbox-Api-Key", "${sandboxApiKey}")\n    .GET().build();`;
  }
  const url = `${gatewayBase}${item.path}`;
  if (lang === "curl") {
    return `curl --tlsv1.3 --cert client.pem --key client.key --cacert server-ca.pem \\\n  -X ${item.method} "${url}" \\\n  -H "X-IPN-Participant: ${activeParticipant}" \\\n  -H "X-IPN-Key-Id: sandbox-1" \\\n  -H "X-IPN-Operation: ${item.opCode}" \\\n  -H "X-IPN-Request-Id: $(uuidgen)" \\\n  -H "X-IPN-Timestamp: $(date -u +%Y-%m-%dT%H:%M:%SZ)" \\\n  -H "X-IPN-Sig-PQ: <base64-ml-dsa-65>" \\\n  -H "X-IPN-Sig-EC: <base64-ecdsa-p256>"`;
  }
  if (lang === "node") return `// Production/Direct mTLS endpoint: ${item.method} ${url}\n// Requires TLS 1.3 mTLS client certificate + ML-DSA-65 & ECDSA P-256 signatures.`;
  if (lang === "python") return `# Production/Direct mTLS endpoint: ${item.method} ${url}\n# Requires TLS 1.3 mTLS client certificate + ML-DSA-65 & ECDSA P-256 signatures.`;
  return `// Native Java 25 ParticipantClient (mTLS 1.3 + ML-DSA-65 + ECDSA P-256):\nParticipantClient client = new ParticipantClient(\n    URI.create("${gatewayBase}"), "${activeParticipant}", "sandbox-1",\n    SigningDomain.development(), Clock.systemUTC(), sslContext, signer, trust, Duration.ofSeconds(15)\n);`;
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

  if (selectedItem.live) {
    pill.textContent = "LIVE TRY-IT";
    pill.className = "live-pill";
    sendBtn.hidden = false;
    sendBtn.disabled = false;
    meta.textContent = selectedItem.isoForm
      ? "Runs real Iso8583Translator + XSD validation on the switch"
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
  sendBtn.textContent = "Sending…";
  try {
    const payload = selectedItem.isoForm ? {
      operation: "translate-8583",
      sender: document.getElementById("f-sender").value,
      receiver: document.getElementById("f-receiver").value,
      amount: document.getElementById("f-amount").value,
      debtorAccount: document.getElementById("f-from").value,
      creditorAccount: document.getElementById("f-to").value
    } : { operation: selectedItem.id };

    const res = await fetch("/api/sandbox/try", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    respBox.hidden = false;
    respStatus.textContent = `HTTP ${res.status} · ${data.elapsedMs ?? 0} ms`;
    if (selectedItem.isoForm && data.iso20022Xml) {
      respVerify.textContent = `XSD-Verified ${data.iso20022Version}`;
      respBody.textContent = `/* ISO 8583 Wire Frame */\n${data.iso8583Wire}\n\n/* Generated ISO 20022 pacs.008 XML */\n${data.iso20022Xml}`;
    } else {
      respVerify.textContent = data.verifiedBy ? `${data.transport} · ${data.verifiedBy} Verified` : "";
      respBody.textContent = JSON.stringify(data.response ?? data, null, 2);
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
    renderPanel();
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
for (const id of ["f-sender", "f-receiver", "f-amount", "f-from", "f-to"]) {
  document.getElementById(id).addEventListener("input", renderSnippet);
}

document.getElementById("btn-gen-key").addEventListener("click", async () => {
  const btn = document.getElementById("btn-gen-key");
  const val = document.getElementById("apikey-value");
  const copyBtn = document.getElementById("btn-copy-key");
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
    hint.textContent = "Active sandbox key generated! All code snippets below are now filled with your key.";
    renderSnippet();
  } catch (err) {
    hint.textContent = "Could not generate key: " + String(err);
  } finally {
    btn.disabled = false;
    btn.textContent = "Regenerate Key";
  }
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
