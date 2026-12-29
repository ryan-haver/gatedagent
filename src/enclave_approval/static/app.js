"use strict";

/* Strict CSP compliant (no inline scripts, textContent-only DOM rendering). */

function b64uToBuf(str) {
  const pad = "=".repeat((4 - (str.length % 4)) % 4);
  const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

function bufToB64u(buf) {
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function el(tag, attrs, text) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "className") node.className = v;
      else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
      else node.setAttribute(k, String(v));
    }
  }
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function setBanner(msg, kind) {
  const b = document.getElementById("status-banner");
  if (!msg) {
    b.className = "message";
    b.textContent = "";
    return;
  }
  b.className = "message " + (kind || "");
  b.textContent = msg;
}

async function api(method, path, body) {
  const opts = {
    method,
    credentials: "same-origin",
    signal: AbortSignal.timeout(20000),
    headers: { Accept: "application/json" },
  };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  let resp, data;
  try {
    resp = await fetch(path, opts);
    data = await resp.json();
    if (!data || typeof data !== "object" || Array.isArray(data) || resp.status >= 500 ||
        (method === "POST" && resp.ok && !Object.keys(data).length)) {
      throw new Error("Invalid response");
    }
  } catch (error) {
    if (method !== "POST") throw error;
    STATE.unconfirmed = true;
    throw new Error("The server did not confirm the result.");
  }
  if (!resp.ok || data.ok === false) {
    throw new Error(data.error_code || data.detail || ("HTTP_" + resp.status));
  }
  return data;
}

function serializeRegistration(cred, label, stepupToken, bootstrapToken) {
  return {
    id: cred.id,
    rawId: bufToB64u(cred.rawId),
    type: cred.type,
    label: label || "Passkey",
    stepup_token: stepupToken || "",
    bootstrap_token: bootstrapToken || "",
    response: {
      attestationObject: bufToB64u(cred.response.attestationObject),
      clientDataJSON: bufToB64u(cred.response.clientDataJSON),
      transports: typeof cred.response.getTransports === "function" ? cred.response.getTransports() : [],
    },
  };
}

function serializeAssertion(cred) {
  return {
    id: cred.id,
    rawId: bufToB64u(cred.rawId),
    type: cred.type,
    response: {
      authenticatorData: bufToB64u(cred.response.authenticatorData),
      clientDataJSON: bufToB64u(cred.response.clientDataJSON),
      signature: bufToB64u(cred.response.signature),
      userHandle: cred.response.userHandle ? bufToB64u(cred.response.userHandle) : null,
    },
  };
}

function decodePublicKeyOptions(opts) {
  const out = structuredClone(opts);
  if (out.challenge) out.challenge = b64uToBuf(out.challenge);
  if (out.user && out.user.id) out.user.id = b64uToBuf(out.user.id);
  if (Array.isArray(out.excludeCredentials)) {
    out.excludeCredentials = out.excludeCredentials.map((c) => ({ ...c, id: b64uToBuf(c.id) }));
  }
  if (Array.isArray(out.allowCredentials)) {
    out.allowCredentials = out.allowCredentials.map((c) => ({ ...c, id: b64uToBuf(c.id) }));
  }
  return out;
}

function fmtTime(ts) {
  if (!ts) return "—";
  return new Date(Number(ts) * 1000).toLocaleString();
}

async function doPasskeyLogin() {
  try {
    setBanner("Tap your passkey to sign in locally (works offline without OIDC)...", "");
    const principal = (document.getElementById("login-principal").value || "").trim();
    const begin = await api("POST", "/api/auth/passkey/begin", { principal_id: principal });
    const cred = await navigator.credentials.get({ publicKey: decodePublicKeyOptions(begin.options) });
    await api("POST", "/api/auth/passkey/finish", serializeAssertion(cred));
    setBanner("Signed in with local WebAuthn passkey.", "ok");
  } catch (err) {
    setBanner("Passkey sign-in failed: " + err.message, "err");
  }
}

async function doLogout() {
  try {
    await api("POST", "/api/auth/logout", {});
    resetSession();
    setBanner("Signed out.", "ok");
  } catch (err) {
    setBanner("Sign-out failed: " + err.message, "err");
  }
}

async function doEnrollPasskey() {
  try {
    const label = (document.getElementById("pk-label").value || "").trim() || "My Passkey";
    const bootEl = document.getElementById("pk-bootstrap");
    const bootstrapToken = bootEl ? (bootEl.value || "").trim() : "";
    let stepupToken = "";
    const myActive = (STATE.me.credentials || []).filter(
      (c) => c.principal_id === STATE.me.principal_id && c.status === "ACTIVE"
    );
    if (myActive.length > 0) {
      setBanner("Step 1/2: Verify an existing active passkey to authorize enrolling a new passkey...", "");
      const sb = await api("POST", "/api/passkeys/stepup/begin", {});
      const scred = await navigator.credentials.get({ publicKey: decodePublicKeyOptions(sb.options) });
      const sf = await api("POST", "/api/passkeys/stepup/finish", serializeAssertion(scred));
      stepupToken = sf.stepup_token;
    }
    setBanner("Register your new passkey now (TouchID / FaceID / Windows Hello / Security Key)...", "");
    const rb = await api("POST", "/api/passkeys/register/begin", { label, stepup_token: stepupToken });
    const ncred = await navigator.credentials.create({ publicKey: decodePublicKeyOptions(rb.options) });
    const rf = await api("POST", "/api/passkeys/register/finish", serializeRegistration(ncred, label, stepupToken, bootstrapToken));
    document.getElementById("pk-label").value = "";
    if (bootEl) bootEl.value = "";
    if (rf.credential && rf.credential.status === "PENDING_ACTIVATION") {
      setBanner("Passkey registered. An administrator must activate it before it can approve actions.", "ok");
    } else {
      setBanner("Passkey registered and active.", "ok");
    }
  } catch (err) {
    setBanner("Passkey enrollment failed: " + err.message, "err");
  } finally {
    $("pk-bootstrap").value = "";
  }
}

async function doActivatePasskey(credId) {
  try {
    setBanner("Verify your administrator passkey to activate this device…", "");
    const sb = await api("POST", "/api/passkeys/stepup/begin", {});
    const scred = await navigator.credentials.get({ publicKey: decodePublicKeyOptions(sb.options) });
    const sf = await api("POST", "/api/passkeys/stepup/finish", serializeAssertion(scred));
    await api("POST", "/api/passkeys/activate", { credential_id: credId, stepup_token: sf.stepup_token });
    setBanner("Passkey activated.", "ok");
  } catch (err) {
    setBanner("Activation failed: " + err.message, "err");
  }
}

async function doRevokePasskey(credId) {
  try {
    setBanner("Verify your passkey to revoke this device…", "");
    const sb = await api("POST", "/api/passkeys/stepup/begin", {});
    const scred = await navigator.credentials.get({ publicKey: decodePublicKeyOptions(sb.options) });
    const sf = await api("POST", "/api/passkeys/stepup/finish", serializeAssertion(scred));
    await api("POST", "/api/passkeys/revoke", { credential_id: credId, stepup_token: sf.stepup_token });
    setBanner("Passkey revoked and sessions invalidated.", "ok");
  } catch (err) {
    setBanner("Revocation failed: " + err.message, "err");
  }
}

async function doApprovePlan(plan) {
  try {
    const stage = plan.state === "PENDING_SECONDARY" ? "secondary" : "primary";
    setBanner("Tap your passkey to approve " + plan.action + " (" + (plan.public_hostname || plan.plan_id) + ")...", "");
    const beg = await api("POST", "/api/approve/begin", {
      plan_id: plan.plan_id,
      stage,
      params_sha256: plan.params_sha256,
    });
    const cred = await navigator.credentials.get({ publicKey: decodePublicKeyOptions(beg.options) });
    const fin = await api("POST", "/api/approve/finish", serializeAssertion(cred));
    setBanner("Plan " + plan.plan_id + " · " + human(fin.plan.state) + ".", "ok");
  } catch (err) {
    setBanner("Approval failed: " + err.message, "err");
  }
}

async function doDenyOrCancel(planId, decision) {
  try {
    await api("POST", "/api/plans/" + decision, { plan_id: planId, reason: "operator_" + decision });
    setBanner("Plan " + planId + " " + (decision === "deny" ? "denied" : "withdrawn") + ".", "ok");
  } catch (err) {
    setBanner("Action failed: " + err.message, "err");
  }
}

async function doStage2Approve(esc) {
  try {
    setBanner("Tap your passkey to approve Stage 2 for " + esc.enclave_id + " / " + (esc.public_hostname || esc.plan_id) + "...", "");
    const beg = await api("POST", "/api/tracker/stage2/begin", {
      plan_id: esc.plan_id,
      enclave_id: esc.enclave_id,
      params_sha256: esc.params_sha256,
    });
    const cred = await navigator.credentials.get({ publicKey: decodePublicKeyOptions(beg.options) });
    const fin = await api("POST", "/api/tracker/stage2/finish", {
      plan_id: esc.plan_id,
      enclave_id: esc.enclave_id,
      assertion: serializeAssertion(cred),
    });
    const dStat = fin.delivery_status || fin.hub_state || "SUBMITTED";
    setBanner("Stage 2 approval for " + esc.enclave_id + " · " + esc.plan_id + " · " + human(dStat) + ". Awaiting confirmation from the originating enclave.", "ok");
  } catch (err) {
    setBanner("Stage 2 approval failed: " + err.message, "err");
  }
}

async function doStage2Deny(esc) {
  try {
    const fin = await api("POST", "/api/tracker/stage2/deny", { plan_id: esc.plan_id, enclave_id: esc.enclave_id });
    const dStat = fin.delivery_status || fin.hub_state || "SUBMITTED";
    setBanner("Stage 2 denial for " + esc.enclave_id + " · " + esc.plan_id + " · " + human(dStat) + ". Awaiting confirmation from the originating enclave.", "ok");
  } catch (err) {
    setBanner("Stage 2 deny failed: " + err.message, "err");
  }
}

const $ = id => document.getElementById(id);
const narrow = matchMedia("(max-width: 800px)");
const STATE = {
  me: null, page: "queue", group: "review", selected: null,
  plans: [], tracker: null, audit: [], busy: false, revision: 0, ready: false, refreshing: false,
};
// Carry only an internal query across a provider round trip, never a redirect URL.
if (location.hash === "#oidc-return") {
  let query = "?plan=";
  try {
    query = sessionStorage.getItem("approval-query") ?? query;
    sessionStorage.removeItem("approval-query");
  } catch { /* Missing intent must not open an unrelated request. */ }
  history.replaceState(null, "", "/" + (query.startsWith("?") || query === "" ? query : "?plan="));
}
let intent = location.search ? new URLSearchParams(location.search) : null;
let selectionRevision = 0;
let nextDeadline = Infinity;
const pageSize = 50;
let offset = 0;

function clearIntent() {
  intent = null;
  history.replaceState(null, "", "/");
  $("link-status").hidden = true;
  offset = 0;
  STATE.selected = null;
}

function resolveIntent(all) {
  const id = intent.get("plan");
  if (intent.has("cs")) {
    const session = intent.get("cs");
    return {error: "This session link is unavailable here. " +
      (/^cs_[a-f0-9]{6,32}$/.test(session) ? "Session " + session : "Invalid session link.")};
  }
  if (!/^pln_[a-f0-9]{16}$/.test(id) || [...intent.keys()].some(k =>
      !["plan", "stage", "enclave"].includes(k) || intent.getAll(k).length !== 1 || !intent.get(k))) {
    return {error: "Invalid approval link."};
  }
  const matches = all.filter(p => p.plan_id === id &&
    (!intent.has("enclave") || intent.get("enclave") === p.enclave_id) &&
    (!intent.has("stage") || p.state === "PENDING_" + intent.get("stage").toUpperCase()));
  const incomplete = STATE.me.is_estate_tracker && STATE.me.tracker_configured && !STATE.tracker;
  if (matches.length !== 1 || incomplete) return {error: matches.length > 1
    ? "Ambiguous approval link. Specify the enclave." : "This request or approval stage is unavailable."};
  return {plan: matches[0]};
}

const titles = {
  queue: "Approvals", changes: "Change sessions", activity: "Activity", enclaves: "Enclaves",
  audit: "Audit log", passkeys: "Passkeys", settings: "Settings",
};
const icons = {
  globe: "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M2 12h20M12 2c-6 6-6 14 0 20 6-6 6-14 0-20",
  server: "M3 3h18v7H3zM3 14h18v7H3zM7 6.5h1M7 17.5h1",
  file: "M5 2h9l5 5v15H5zM14 2v6h5M9 12h6M9 16h5",
  check: "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M8 12l3 3 5-6",
  key: "M21 8a6 6 0 1 1-12 0 6 6 0 1 1 12 0M10 12l-8 8v2h5v-3h3v-2l3-3M16 7h.2",
};

function icon(name) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  const path = document.createElementNS(ns, "path");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("class", "icon");
  svg.setAttribute("viewBox", "0 0 24 24");
  path.setAttribute("fill", "none");
  path.setAttribute("stroke", "currentColor");
  path.setAttribute("stroke-width", "1.8");
  path.setAttribute("stroke-linejoin", "round");
  path.setAttribute("stroke-linecap", "round");
  path.setAttribute("d", icons[name]);
  svg.append(path);
  return svg;
}

function node(tag, cls, text) {
  return el(tag, {className: cls}, text);
}

function facts(entries) {
  const dl = node("dl", "facts");
  for (const [label, value, full] of entries) {
    if (value == null || value === "") continue;
    const field = node("div", full ? "full" : "");
    field.append(el("dt", null, label), el("dd", null, value));
    dl.append(field);
  }
  return dl;
}

function human(value) {
  const s = String(value || "").replaceAll("_", " ").toLowerCase();
  return s.charAt(0).toUpperCase() + s.slice(1);
}

function hasPasskey() {
  return STATE.me.credentials.some(c => c.principal_id === STATE.me.principal_id && c.status === "ACTIVE");
}

function focusKey(element) {
  return element?.dataset.focus || element?.id;
}

// Preserve open evidence and the exact focused control across polling updates.
// Never substitute a different request when the current decision disappears.
function redraw(container, draw) {
  const current = document.activeElement;
  const key = container.contains(current) && focusKey(current);
  const list = container === $("workspace") ? $("requests") : null;
  const scroll = list?.scrollTop;
  const open = new Set([...container.querySelectorAll("details[open]")].map(d => d.dataset.item));
  draw();
  for (const d of container.querySelectorAll("details")) d.open = open.has(d.dataset.item);
  if (list) list.scrollTop = scroll;
  if (key && !current.isConnected) {
    const replacement = [...container.querySelectorAll("[data-focus]")].find(b => focusKey(b) === key);
    (replacement || $("page-title")).focus({preventScroll: true});
  }
}

function disclosure(key, title, content) {
  const box = el("details", {"data-item": key});
  box.append(el("summary", {"data-focus": "details/" + key}, title), content);
  return box;
}

function confirmAction(label, message) {
  const dialog = $("confirm");
  $("confirm-title").textContent = label + "?";
  $("confirm-body").textContent = message;
  $("confirm-action").textContent = label;
  dialog.returnValue = "";
  return new Promise(resolve => {
    dialog.addEventListener("close", () => resolve(dialog.returnValue === "yes"), {once: true});
    dialog.showModal();
  });
}

// Only one ceremony or confirmation at a time. Discard earlier polling results.
async function run(operation) {
  if (STATE.busy) return;
  STATE.busy = true;
  STATE.unconfirmed = false;
  STATE.revision++;
  $("main").setAttribute("aria-busy", "true");
  try {
    await operation();
  } catch (error) {
    setBanner(error.message, "err");
  } finally {
    // Keep the old controls locked until the post-decision read finishes.
    try {
      await refreshAll(true);
    } finally {
      STATE.busy = false;
      if (STATE.unconfirmed) {
        setBanner("Result unconfirmed. Check the latest status before taking another action. No request was repeated.", "err");
      }
      $("main").removeAttribute("aria-busy");
    }
  }
}

function action(label, key, operation, cls = "") {
  const button = el("button", {
    className: cls, "data-focus": key, onClick: () => run(operation),
  }, label);
  if (cls.includes("primary")) button.prepend(icon("key"));
  return button;
}

function planKey(p) {
  return [p.remote ? "estate" : "local", p.enclave_id, p.plan_id, p.plan_generation, p.params_sha256, p.state].join("/");
}

function pending(p) {
  return p.state === "PENDING_PRIMARY" || p.state === "PENDING_SECONDARY";
}

function delegated(p) {
  return !p.remote && p.state === "PENDING_SECONDARY" && !STATE.me.is_estate_tracker;
}

function deadline(p) {
  if (p.remote) return p.expires_at;
  return p.state === "PENDING_PRIMARY" ? p.stage1_expires_at : p.stage2_expires_at;
}

function stageLabel(p) {
  if (!pending(p)) return human(p.state);
  if (p.delivery_status === "QUEUED_LOCAL") return "Queued locally";
  if (p.delivery_status === "SUBMITTED") return "Sent to hub";
  if (p.delivery_status) return human(p.delivery_status);
  if (delegated(p)) return "Waiting for Stage 2";
  return p.state === "PENDING_SECONDARY" ? "Stage 2 of 2" : "Stage 1 of " + p.stages_required;
}

function actionName(p) {
  const names = {
    public_exposure_open: "Open public access", public_exposure_renew: "Renew public access",
    public_exposure_disable: "Close public access", vm_power: "VM power",
  };
  if (p.action === "vm_power") {
    const op = parameters(p)?.operation;
    if (["start", "stop", "restart", "reboot", "shutdown"].includes(op)) return human(op) + " VM";
  }
  return Object.hasOwn(names, p.action) ? names[p.action] : p.action;
}

function parameters(p) {
  if (p.preview) return p.preview;
  try {
    const data = JSON.parse(p.params_json);
    return data && typeof data === "object" && !Array.isArray(data) ? data : null;
  } catch {
    return null;
  }
}

function target(p) {
  const args = parameters(p);
  if (p.public_hostname || p.slot_id) return [p.public_hostname, p.slot_id].filter(Boolean).join(" / ");
  if (p.action === "vm_power" && (Number.isSafeInteger(args?.vmid) || typeof args?.vmid === "string")) {
    return "VM " + args.vmid;
  }
  if (typeof args?.from === "string" && typeof args?.to === "string") return args.from + " → " + args.to;
  return p.plan_id;
}

function timeLeft(p) {
  const seconds = Number(deadline(p)) - Math.floor(Date.now() / 1000);
  if (!Number.isFinite(seconds)) return "No deadline";
  if (seconds <= 0) return "Window ended";
  if (seconds < 60) return "<1 min";
  return Math.ceil(seconds / 60) + " min";
}

function approvalBlock(p) {
  const me = STATE.me;
  if (p.delivery_status) return stageLabel(p);
  if (!(deadline(p) > Date.now() / 1000)) return "The approval window has closed or is unavailable.";
  if (p.remote && !me.can_review_estate) return "An estate administrator must decide this request.";
  if (p.remote && !me.hub_configured) return "No relay hub configured.";
  if (p.remote && !p.verified_against_chain) return "Waiting for verification against the event chain.";
  if (delegated(p)) return "The primary enclave handles the second approval.";
  const secondary = p.state === "PENDING_SECONDARY";
  if (secondary && p.stage1_principal === me.principal_id) return "A different approver must complete Stage 2.";
  if (!p.remote && !(secondary ? me.can_review_secondary : me.can_review_primary)) return "Waiting for the designated approver.";
  if (!p.remote && p.policy_digest !== me.policy_digest) return "The policy has changed. Request a new plan.";
  if (!hasPasskey()) return "An active passkey is required to approve.";
  if (!p.params_sha256 || !(p.has_params ?? parameters(p))) return "Request details unavailable. Approval disabled.";
  return "";
}

function decisionControls(p) {
  const box = node("div", "decision");
  const controls = node("div", "row actions");
  const me = STATE.me;
  const key = planKey(p);
  if (p.delivery_status) {
    const status = {
      STATUS_UNAVAILABLE: "Delivery status unavailable. Refresh before making a decision.",
      QUEUED_LOCAL: "Saved locally. Waiting for a relay hub to accept the decision.",
      SUBMITTED: "Sent to the relay. Awaiting confirmation from " + p.enclave_id + ".",
      APPLIED_BY_ENCLAVE: "Applied by the originating enclave. Waiting for updated plan details.",
      EXPIRED_OR_CANCELLED: "This decision expired or was cancelled.",
    };
    const decision = p.local_decision === "APPROVED_READY" ? "Approved" : human(p.local_decision);
    box.append(node("p", "outcome muted", (decision ? decision + ". " : "") +
      (status[p.delivery_status] || human(p.delivery_status))));
    return box;
  }
  if (p.remote && (!me.can_review_estate || !me.hub_configured || !p.verified_against_chain)) {
    box.append(node("p", "outcome muted", !me.can_review_estate ? "An estate administrator must decide this request."
      : !me.hub_configured ? "No relay hub configured." : "Waiting for verification against the event chain."));
    return box;
  }
  const withdraw = delegated(p);
  const label = withdraw ? "Withdraw request" : "Deny request";
  controls.append(action(label, "deny/" + key, async () => {
    if (!await confirmAction(label, [p.enclave_id, p.action, target(p), p.plan_id].join(" · "))) return;
    await fetchDetail(p);
    if (p.remote) await doStage2Deny(p);
    else await doDenyOrCancel(p.plan_id, withdraw ? "cancel" : "deny");
  }, "danger"));
  const reason = approvalBlock(p);
  if (reason) box.append(node("p", "outcome muted", reason));
  else controls.append(action("Approve with passkey", "approve/" + key, async () => {
    await fetchDetail(p);
    const blocked = approvalBlock(p);
    if (blocked) throw new Error(blocked);
    if (p.remote) await doStage2Approve(p);
    else await doApprovePlan(p);
  }, "primary with-icon"));
  box.append(controls);
  return box;
}

function reviewPlan(p) {
  const view = $("review");
  view.hidden = !p;
  view.replaceChildren();
  if (!p) return;
  const head = node("div", "row");
  head.append(node("span", "stage", stageLabel(p)), node("code", "end hint", p.plan_id));
  view.append(head, el("h2", null, actionName(p)), el("p", null, target(p)));
  const fields = [["Enclave", p.enclave_id], pending(p) && !approvalBlock(p)
    ? ["Decide by", fmtTime(deadline(p))] : ["Updated", fmtTime(p.updated_at)]];
  if (p.exposure_expires_at) fields.push(["Public access ends", fmtTime(p.exposure_expires_at)]);
  if (p.ready_expires_at && p.state === "APPROVED_READY") fields.push(["Claim by", fmtTime(p.ready_expires_at)]);
  if (p.terminal_reason) fields.push(["Reason", p.terminal_reason]);
  if (p.remote) fields.push(["Execution", "Controlled by the originating enclave"]);
  if (p.execution_mode) fields.push(["Execution", p.execution_mode === "on_final_approval"
    ? "Automatic after final approval" : "Worker must claim after approval"]);
  const args = parameters(p);
  // Use the original JSON when parsing would round a number or alter a value.
  const exact = args && JSON.stringify(args) === p.params_json;
  if (exact) {
    for (const [name, value] of Object.entries(args)) {
      const labels = {port: "Port", protocol: "Protocol", vmid: "VM ID", operation: "Operation"};
      fields.push([Object.hasOwn(labels, name) ? labels[name] : "Parameter · " + name, JSON.stringify(value)]);
    }
  }
  view.append(facts(fields));
  if (!exact) view.append(el("pre", null, p.params_json || "Parameters unavailable"));
  const flow = node("div", "row flow");
  for (const [stage, principal] of [[1, p.stage1_principal], [2, p.stage2_principal]]) {
    if (!principal) continue;
    const step = node("span", "step ok");
    step.append(icon("check"), "Stage " + stage + " · " + principal);
    flow.append(step);
  }
  flow.append(node("span", "step", pending(p) && !p.delivery_status && !delegated(p)
    ? (p.state === "PENDING_PRIMARY" ? "Owner approval required" : "Second approval required")
    : stageLabel(p)));
  view.append(flow);
  const evidence = node("div", "evidence");
  evidence.append(el("pre", null, p.params_json || "Parameters unavailable"), facts([
    ["Action", p.action], ["Generation", p.plan_generation],
    ["Plan digest", p.params_sha256, true], ["Policy digest", p.policy_digest, true],
    ["Registry digest", p.registry_digest, true], ["Stage 1 evidence", p.stage1_evidence_hash, true],
    ["Stage 2 evidence", p.stage2_evidence_hash, true], ["Delivery", human(p.delivery_status)],
    ["Decision", human(p.local_decision)],
  ]));
  view.append(disclosure(planKey(p), "Exact request and verification details", evidence));
  if (pending(p)) view.append(decisionControls(p));
}

async function fetchDetail(p) {
  const query = new URLSearchParams({source: p.remote ? "estate" : "local", enclave: p.enclave_id,
    plan: p.plan_id, version: p.version});
  const data = await api("GET", "/api/review?" + query);
  const detail = {...data.plan, version: data.version, remote: p.remote};
  if (!p.version || data.version !== p.version || planKey(detail) !== planKey(p)) {
    throw new Error("Request changed. Refresh and review again.");
  }
  return detail;
}

function choose(p) {
  const revision = ++selectionRevision;
  const key = p ? planKey(p) : "";
  STATE.selected = key;
  for (const b of $("requests").querySelectorAll(".request")) {
    const active = b.dataset.focus === key;
    b.setAttribute("aria-expanded", String(active));
    if (active && narrow.matches) b.after($("review"));
  }
  if (!narrow.matches || !key) $("workspace").append($("review"));
  if (!p) return reviewPlan(null);
  const view = $("review");
  view.hidden = false;
  view.replaceChildren(node("p", "empty", "Loading request…"));
  fetchDetail(p).then(detail => {
    if (revision === selectionRevision) reviewPlan(detail);
  }).catch(() => {
    if (revision !== selectionRevision) return;
    view.replaceChildren(node("p", "empty", "Request changed or unavailable. Refresh and review again."));
    STATE.detailFailed = true;
    $("retry").hidden = false;
  });
}

function updateDeadlines() {
  if (Date.now() / 1000 >= nextDeadline) return renderInbox();
  for (const when of $("requests").querySelectorAll("[data-deadline]")) {
    const expires_at = Number(when.dataset.deadline);
    when.textContent = timeLeft({remote: true, expires_at});
    when.className = "when " + (expires_at - Date.now() / 1000 <= 300 ? "urgent" : "hint");
  }
}

function renderInbox() {
  let all = STATE.plans.concat((STATE.tracker?.escalations || []).map(e => ({...e, remote: true})));
  nextDeadline = Infinity;
  if (intent && ["queue", "activity"].includes(STATE.page)) {
    const {plan, error} = resolveIntent(all);
    $("link-status").hidden = false;
    $("link-message").textContent = error || "Linked request · " + plan.plan_id;
    all = plan ? [plan] : [];
    STATE.selected = plan ? planKey(plan) : "";
    STATE.group = plan && pending(plan) && approvalBlock(plan) ? "waiting" : "review";
    STATE.page = plan && !pending(plan) ? "activity" : "queue";
    $("queue").hidden = $("activity").hidden = true;
    $("page-title").textContent = "Linked request";
    $("activity-query").value = $("activity-state").value = "";
  }
  const review = [], waiting = [], activity = [];
  for (const p of all) {
    if (!pending(p)) activity.push(p);
    else if (approvalBlock(p)) waiting.push(p);
    else {
      nextDeadline = Math.min(nextDeadline, deadline(p));
      review.push(p);
    }
  }
  $("count").textContent = $("review-total").textContent = review.length;
  $("waiting-total").textContent = waiting.length;
  if (!["queue", "activity"].includes(STATE.page)) return;
  const history = STATE.page === "activity";
  let rows = STATE.group === "waiting" ? waiting : review;
  if (history) {
    const filter = $("activity-state");
    const states = [...new Set(activity.map(p => p.state))].sort();
    if (filter.value && !states.includes(filter.value)) states.push(filter.value);
    if (filter.dataset.states !== JSON.stringify(states)) {
      const old = filter.value;
      filter.replaceChildren(new Option("All statuses", ""), ...states.map(s => new Option(human(s), s)));
      filter.value = old;
      filter.dataset.states = JSON.stringify(states);
    }
    const q = $("activity-query").value.toLowerCase().trim();
    rows = activity.filter(p => (!filter.value || p.state === filter.value) &&
      [p.action, actionName(p), target(p), p.plan_id, p.enclave_id].join(" ").toLowerCase().includes(q));
    rows.sort((a,b) => b.updated_at - a.updated_at);
  } else {
    rows.sort((a,b) => deadline(a) - deadline(b));
  }
  redraw($("workspace"), () => {
    const list = $("requests");
    $("workspace").append($("review"));
    list.replaceChildren();
    const index = rows.findIndex(p => planKey(p) === STATE.selected);
    if (index >= 0) offset = Math.floor(index / pageSize) * pageSize;
    if (offset >= rows.length) offset = 0;
    if (rows.length > pageSize) {
      const bar = node("div", "row");
      const move = direction => {
        if (STATE.busy) return;
        offset += pageSize * direction;
        STATE.selected = null;
        list.scrollTop = 0;
        renderInbox();
      };
      const prev = el("button", {onClick: () => move(-1)}, "Previous");
      const next = el("button", {onClick: () => move(1)}, "Next");
      prev.disabled = !offset;
      next.disabled = offset + pageSize >= rows.length;
      bar.append(prev, (offset + 1) + "–" + Math.min(offset + pageSize, rows.length) + " of " + rows.length, next);
      list.append(bar);
      rows = rows.slice(offset, offset + pageSize);
    }
    if (!rows.length && !intent) list.append(node("p", "empty", history ? "No matching activity."
      : STATE.group === "waiting" ? "No waiting requests." : "No requests to review."));
    for (const p of rows) {
      const key = planKey(p);
      const button = el("button", {
        className: "request", "data-focus": key, "aria-controls": "review",
        onClick: () => {
          if (STATE.busy) return;
          choose(narrow.matches && STATE.selected === key ? null : p);
        },
      });
      const subject = node("span", "subject");
      subject.append(icon(p.public_hostname ? "globe" : p.action === "vm_power" ? "server" : "file"), actionName(p));
      const timed = !history && !approvalBlock(p);
      const urgent = timed && deadline(p) - Date.now() / 1000 <= 300;
      const when = node("span", "when " + (urgent ? "urgent" : "hint"), history ? human(p.state)
        : timed ? timeLeft(p) : p.delivery_status ? "" : deadline(p) <= Date.now() / 1000 ? "Ended" : "Waiting");
      if (timed) when.dataset.deadline = deadline(p);
      button.append(subject, when,
        node("span", "target", target(p)), node("span", "origin meta", p.enclave_id + " · " +
          (history ? fmtTime(p.updated_at) : stageLabel(p))));
      list.append(button);
    }
    const current = rows.find(p => planKey(p) === STATE.selected);
    choose(STATE.selected === null ? rows[0] : current);
    if (!rows.length) STATE.selected = null;
    if (rows.length && $("review").hidden && !narrow.matches) {
      $("review").hidden = false;
      $("review").append(node("p", "empty", "Select a request to review its details."));
    }
  });
}

function renderCredentials() {
  const me = STATE.me;
  const active = hasPasskey();
  const awaiting = me.credentials.some(c => c.principal_id === me.principal_id && c.status === "PENDING_ACTIVATION");
  $("setup").hidden = active || STATE.page === "passkeys";
  $("setup-text").textContent = awaiting ? "Your passkey is waiting for administrator activation." : "Register a passkey before approving requests.";
  $("bootstrap").hidden = !me.bootstrap_available;
  $("pk-bootstrap").required = me.bootstrap_available;
  if (!me.bootstrap_available) $("pk-bootstrap").value = "";
  $("pk-guide").textContent = active
    ? "Name the new device. Verify your existing passkey first, then register the new one."
    : me.bootstrap_available
      ? "Name your device and enter the one-time administrator code. Register a backup once your first passkey is active."
      : "Name the device, then follow your browser’s prompts. An administrator must activate the registered passkey.";
  redraw($("keys"), () => {
    const list = $("keys");
    list.replaceChildren();
    if (!me.credentials.length) list.append(node("p", "empty", "No devices registered yet."));
    for (const c of me.credentials) {
      const row = node("div", "row device");
      const id = c.credential_id;
      const label = c.label + " · " + c.principal_id;
      row.append(disclosure(id, label, facts([
        ["Credential ID", id, true], ["Role", human(c.role)], ["Sign count", c.sign_count],
        ["Registered", fmtTime(c.created_at)], ["Activated by", c.activated_by],
      ])), node("span", c.status === "ACTIVE" ? "ok" : "muted", human(c.status)));
      if (c.status === "PENDING_ACTIVATION" && me.can_activate_passkeys) {
        row.append(action("Activate", "activate/" + id, () => doActivatePasskey(id)));
      }
      if (c.status !== "REVOKED" && active) {
        row.append(action("Revoke", "revoke/" + id, async () => {
          if (await confirmAction("Revoke passkey", label + " · " + id + String.fromCharCode(10) +
              "This invalidates sessions for this account. Check that another sign-in method is available.")) {
            await doRevokePasskey(id);
          }
        }, "danger"));
      }
      list.append(row);
    }
  });
}

function renderAudit() {
  const local = $("audit-source").value === "local";
  const events = local ? STATE.audit : STATE.tracker?.events;
  const q = $("audit-query").value.toLowerCase().trim();
  const rows = (events || []).filter(ev => Object.values(ev).join(" ").toLowerCase().includes(q));
  $("audit-total").textContent = events ? rows.length + " of " + events.length + " recent events · Up to 100 per source"
    : "Event source unavailable. Refresh to try again.";
  redraw($("events"), () => {
    const list = $("events");
    list.replaceChildren();
    if (!rows.length) list.append(node("p", "empty", events ? "No matching events." : "Events unavailable."));
    for (const ev of rows) {
      const item = disclosure(ev.enclave_id + "/" + ev.event_id,
        [human(ev.event_type), ev.enclave_id, ev.principal_id].filter(Boolean).join(" · "), facts([
          ["Event ID", ev.event_id], ["Sequence", ev.seq], ["Plan ID", ev.plan_id], ["Stage", ev.stage],
          ["Action", ev.action], ["Author", ev.author_kid || ev.issuer_kid], ["Signer", ev.signer_kid],
          ["Event hash", ev.event_hash, true], ["Previous hash", ev.prev_hash, true],
          ["Plan digest", ev.params_sha256, true], ["Policy digest", ev.policy_digest, true],
          ["Evidence hash", ev.evidence_hash, true],
        ]));
      item.className = "event";
      item.firstChild.append(node("span", "meta", [fmtTime(ev.occurred_at), ev.plan_id,
        local ? "Local ledger" : human(ev.chain_status)].join(" · ")));
      list.append(item);
    }
  });
}

function renderEnclaves() {
  const list = $("heartbeats");
  list.replaceChildren();
  if (!STATE.tracker?.heartbeats.length) list.append(node("p", "empty panel",
    STATE.tracker ? "No heartbeats received." : "Tracker unavailable."));
  for (const h of STATE.tracker?.heartbeats || []) {
    const panel = node("div", "panel pad");
    const healthy = h.status === "HEALTHY";
    panel.append(el("h2", null, h.enclave_id),
      node("p", healthy ? "ok" : "warning", healthy ? "Healthy" : "Heartbeat overdue"),
      facts([["Last seen", fmtTime(h.last_seen_at)], ["Sequence", h.last_seq],
        ["Chain gap", h.gap_detected ? "Gap detected" : "None reported"], ["Chain head", h.chain_head, true]]));
    list.append(panel);
  }
}

function changeLink() {
  if (!intent?.has("cs") || [...intent].length !== 1) return "";
  const id = intent.get("cs");
  return /^cs_[a-f0-9]{16}$/.test(id) ? id : "";
}

function renderChanges() {
  const root = $("changes");
  const data = STATE.changes;
  if (!data) {
    root.replaceChildren(node("p", "message warning", "Session unavailable. Refresh to check the ledger."));
    return;
  }
  if (data.sessions) {
    root.replaceChildren(node("p", "muted", "Up to 200 pending reviews and the 30 most recently updated sessions."));
    const list = node("div", "panel session-list");
    for (const s of data.sessions) {
      const item = el("button", {className: "request", onClick: () => {
        if (!STATE.busy) location.assign("/?cs=" + encodeURIComponent(s.cs_id));
      }});
      item.append(node("span", "subject", s.title), node("span", "stage", human(s.state)),
        node("span", "meta origin", s.principal_id + " · " + s.cs_id + " · Revision " + s.epoch));
      list.append(item);
    }
    if (!data.sessions.length) list.append(node("p", "empty", "No change sessions yet."));
    root.append(list);
    return;
  }
  const s = data.session;
  if (!s || changeLink() !== s.cs_id) {
    root.replaceChildren(node("p", "message warning", "The linked session is unavailable."));
    return;
  }
  const previous = root.dataset.revision === s.cs_id + "/" + s.epoch
    ? Object.fromEntries([...root.querySelectorAll("input, select")].map(input => [input.name, input.value])) : {};
  root.dataset.revision = s.cs_id + "/" + s.epoch;
  const overview = node("div", "panel pad");
  const pendingReview = ["PENDING_APPROVAL", "AMENDMENT_PENDING"].includes(s.state);
  overview.append(node("p", "stage", human(s.state) + " · Revision " + s.epoch),
    el("h2", null, s.title), node("p", "muted", s.rationale),
    facts([["Requested by", s.principal_id], ["Session", s.cs_id], ["Completed", s.completed_steps + " of " + s.steps.length],
      [pendingReview ? "Decide by" : "Session ends", fmtTime(pendingReview ? s.approval_deadline : s.session_not_after)],
      ["Idle deadline", ["ACTIVE", "HALTED"].includes(s.state) && s.idle_deadline ? fmtTime(s.idle_deadline) : null],
      ["Cancel by", s.state === "CANCEL_REQUIRED" && s.lock_deadline ? fmtTime(s.lock_deadline) : null],
      ["Amendment", s.amendment_reason, true], ["Outcome", human(s.state_cause)],
      ["Denial", human(s.operator_denial?.reason_code)], ["Next action", human(s.next_action)]]));
  root.replaceChildren(overview);
  const layout = node("div", "session-layout");
  const steps = node("div", "panel pad");
  steps.append(el("h2", null, "Ordered operations"));
  for (const item of s.steps) {
    const part = node("article", "change-step");
    const done = item.step <= s.completed_steps;
    part.append(node("div", done ? "ok" : "stage", "Step " + item.step + " · " +
      (done ? "Completed" : item.min_tier) + " · " + item.domain + " / " + item.tool),
      el("h3", null, item.display), node("p", "muted", "Target · " + item.target_key),
      el("pre", null, JSON.stringify(item.params, null, 2)));
    const facts = item.resolution?.payload?.facts;
    if (facts?.endpoint) part.append(node("p", "muted", "Destination · " + facts.endpoint + " · " + facts.downstream_tool));
    if (facts?.undo_hint) part.append(node("p", "muted", "Recovery · " + facts.undo_hint));
    part.append(disclosure(s.cs_id + item.step, "Worker resolution and digest",
      el("pre", null, JSON.stringify({resolution: item.resolution, step_digest: item.step_digest}, null, 2))));
    steps.append(part);
  }
  for (const a of s.attempts || []) steps.append(node("p", "hint", "Step " + a.step + " · " + human(a.status) + " · " + a.attempt_id));
  const controls = node("div", "panel pad session-controls");
  layout.append(steps, controls);
  root.append(layout);
  const identity = {cs_id: s.cs_id, epoch: s.epoch, bundle_digest: s.bundle_digest};
  const post = (name, body = {}) => api("POST", "/api/changes/" + name, {...identity, ...body});
  const ref = s.cs_id + " · Revision " + s.epoch;
  const termLabels = {granted_session_ttl_s: "Session length (seconds)", granted_idle_timeout_s: "Idle limit (seconds)",
    granted_max_amendments: "Maximum amendments", granted_idle_renewals_per_gap: "Idle renewals per gap"};
  controls.append(el("h2", null, pendingReview ? "Review limits" : "Session limits"));
  if (pendingReview) {
    const fields = {};
    const eligible = s.can_approve && s.approval_deadline > Date.now() / 1000;
    for (const [name, title] of Object.entries(termLabels)) {
      const input = el("input", {type: "number", name, min: 0, step: 1, required: ""});
      input.value = previous[name] ?? s.granted_terms?.[name] ?? s.prefilled_terms[name];
      input.disabled = !eligible;
      fields[name] = input;
      const label = el("label", null, title);
      label.append(input);
      controls.append(label);
    }
    if (eligible) {
      controls.append(node("p", "hint", "Approval allows the agent to run the remaining steps in order. No step runs on approval."));
      controls.append(action("Approve with passkey", ref, async () => {
        const terms = {};
        for (const [name, input] of Object.entries(fields)) {
          if (!input.reportValidity()) return;
          terms[name] = input.valueAsNumber;
        }
        const begin = await post("begin", {terms});
        const cred = await navigator.credentials.get({publicKey: decodePublicKeyOptions(begin.options)});
        await post("finish", {assertion: serializeAssertion(cred)});
        setBanner("Approved " + ref, "ok");
      }, "primary with-icon"));
    } else controls.append(node("p", "warning", "Approval requires a current request, verified steps and an eligible independent passkey."));
    const choices = el("select", {name: "denial"});
    for (const code of ["not_now", "wrong_target", "wrong_order", "too_broad", "use_lab_first", "unsafe"])
      choices.append(new Option(human(code), code));
    choices.value = previous.denial || "not_now";
    const label = el("label", null, "Reason for denial");
    label.append(choices);
    controls.append(label, action("Deny session", "deny" + ref, async () => {
      if (await confirmAction("Deny session", ref + " · " + human(choices.value))) {
        await post("deny", {reason_code: choices.value});
        setBanner("Denied " + ref, "ok");
      }
    }, "danger"));
  } else {
    controls.append(facts(Object.entries(termLabels).map(([key, label]) => [label, s.granted_terms?.[key]])));
    if (["ACTIVE", "STEP_RUNNING", "HALTED", "CANCEL_REQUIRED"].includes(s.state)) {
      controls.append(action("Revoke remaining steps", "revoke" + ref, async () => {
        if (await confirmAction("Revoke remaining steps", ref + ". A started operation may still finish.")) {
          await post("revoke");
          setBanner("Revoked " + ref, "ok");
        }
      }, "danger"));
    }
  }
  controls.append(disclosure(ref, "Session digest", el("pre", null, s.bundle_digest)));
  if (s.can_export) controls.append(action("Export ledger evidence", "export" + ref, async () => {
    if (!await confirmAction("Export ledger evidence", "Includes event history for every session on this ledger.")) return;
    const result = await post("export");
    const url = URL.createObjectURL(new Blob([JSON.stringify(result.bundle)], {type: "application/json"}));
    el("a", {href: url, download: s.cs_id + ".hitl.json"}).click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }));
}

function display() {
  if (intent && ["queue", "activity"].includes(STATE.page)) STATE.page = "queue";
  const me = STATE.me;
  $("changes-link").hidden = !me.session_review;
  $("estate-link").hidden = !me.is_estate_tracker;
  $("audit-source").hidden = !me.is_estate_tracker;
  $("page-title").textContent = titles[STATE.page];
  document.title = titles[STATE.page] + " · " + me.display_name + " · GatedAgent";
  for (const btn of $("navigation").children) {
    if (btn.dataset.page === STATE.page) btn.setAttribute("aria-current", "page");
    else btn.removeAttribute("aria-current");
  }
  for (const page of Object.keys(titles)) $(page).hidden = STATE.page !== page;
  for (const b of document.querySelectorAll("[data-group]")) b.setAttribute("aria-pressed", String(b.dataset.group === STATE.group));
  $("workspace").hidden = !["queue", "activity"].includes(STATE.page);
  renderInbox();
  renderCredentials();
  if (STATE.page === "changes") renderChanges();
  if (STATE.page === "enclaves") renderEnclaves();
  if (STATE.page === "audit") renderAudit();
  if (STATE.page === "settings") {
    $("deployment").replaceChildren(facts([
      ["Account", me.principal_id], ["Sign-in method", me.auth_method],
      ["Enclave", me.enclave_id], ["Role", human(me.enclave_role)], ["Peer", me.peer_kid],
      ["Storage", me.storage_backend], ["Relay hub", me.hub_configured ? "Configured" : "Not configured"],
      ["SSO", me.oidc_enabled ? "Enabled" : "Disabled"], ["Policy digest", me.policy_digest, true],
    ]));
  }
}

function resetSession() {
  selectionRevision++;
  STATE.changes = null;
  $("changes").replaceChildren();
  offset = 0;
  $("link-status").hidden = true;
  Object.assign(STATE, {me: null, selected: null, plans: [], audit: [], tracker: null, page: "queue", group: "review", ready: false});
  for (const id of ["navigation", "app-shell", "account", "login-card"]) $(id).hidden = true;
  for (const id of ["review", "requests", "keys", "events", "heartbeats", "deployment", "user-badge",
    "tracker-warning", "confirm-body", "count", "review-total", "waiting-total"]) $(id).replaceChildren();
  $("enroll").reset();
  $("login-principal").replaceChildren();
  $("audit-query").value = $("activity-query").value = "";
  $("activity-state").replaceChildren(new Option("All statuses", ""));
  delete $("activity-state").dataset.states;
  $("audit-source").value = "local";
  document.title = "GatedAgent";
}

function login(me) {
  const previous = $("login-principal").value;
  const select = $("login-principal");
  select.replaceChildren(...me.known_principals.map(p => new Option(p, p)));
  if (me.known_principals.includes(previous)) select.value = previous;
  $("btn-passkey-login").disabled = !select.value;
  $("btn-passkey-login").classList.toggle("primary", !me.oidc_enabled);
  $("sso").hidden = !me.oidc_enabled;
  $("login-card").hidden = false;
}

async function refreshAll(afterOperation = false) {
  if (STATE.busy && afterOperation !== true) return;
  const revision = ++STATE.revision;
  const stale = () => revision !== STATE.revision;
  STATE.refreshing = true;
  try {
    const me = await api("GET", "/api/me");
    if (stale()) return;
    $("connection").textContent = "";
    $("retry").hidden = true;
    if (!STATE.me && $("status-banner").textContent === "Checking session…") setBanner("");
    if (!me.authenticated) {
      if (STATE.me) setBanner("Session ended. Sign in to continue.");
      resetSession();
      login(me);
      return;
    }
    if (STATE.me && STATE.me.principal_id !== me.principal_id) {
      resetSession();
      setBanner("");
    }
    $("login-card").hidden = true;
    $("account").hidden = false;
    $("user-badge").textContent = me.principal_id + " · " + me.auth_method;
    if (changeLink() && me.session_review) STATE.page = "changes";
    if (STATE.page === "changes" && !me.session_review) STATE.page = "queue";
    const needAudit = STATE.page === "audit";
    const needChanges = STATE.page === "changes";
    const [plans, tracker, audit, changes] = await Promise.all([
      api("GET", "/api/plans?view=summary"),
      me.is_estate_tracker && me.tracker_configured ? api("GET", needAudit ? "/api/tracker" : "/api/tracker?view=summary").catch(() => null) : null,
      needAudit ? api("GET", "/api/audit").catch(() => null) : null,
      needChanges ? api("GET", "/api/changes" + (changeLink() ? "?cs=" + changeLink() : "")).catch(() => null) : null,
    ]);
    if (stale()) return;
    // Avoid replacing the DOM while someone reads or selects unchanged evidence.
    const changed = STATE.detailFailed || !STATE.ready || JSON.stringify(STATE.me) !== JSON.stringify(me)
      || JSON.stringify(STATE.plans) !== JSON.stringify(plans.plans)
      || JSON.stringify(STATE.tracker?.escalations) !== JSON.stringify(tracker?.escalations);
    const changesUpdated = JSON.stringify(STATE.changes) !== JSON.stringify(changes);
    STATE.changes = changes;
    STATE.me = me;
    STATE.detailFailed = false;
    STATE.plans = plans.plans;
    STATE.tracker = tracker;
    STATE.audit = audit?.events;
    $("tracker-warning").textContent = me.is_estate_tracker && !tracker
      ? (me.tracker_configured ? "Tracker unavailable. Only local requests are shown." : "No tracker database connected. Showing local requests.") : "";
    $("navigation").hidden = $("app-shell").hidden = false;
    $("updated").textContent = "Updated " + new Date().toLocaleTimeString();
    if (changed || changesUpdated || !["queue", "activity", "changes"].includes(STATE.page)) display();
    else if (STATE.page === "queue") updateDeadlines();
    STATE.ready = true;
  } catch (error) {
    if (stale()) return;
    resetSession();
    if (!STATE.unconfirmed) setBanner("");
    $("connection").textContent = "Could not refresh the portal. " + error.message;
    $("retry").hidden = false;
  } finally {
    if (!stale()) STATE.refreshing = false;
  }
}

function preference(name) {
  const select = $(name);
  const key = "gatedagent." + name;
  try {
    const value = localStorage.getItem(key);
    if ([...select.options].some(o => o.value === value)) select.value = value;
  } catch { /* Storage may be disabled. */ }
  document.documentElement.dataset[name] = select.value;
  select.addEventListener("change", () => {
    document.documentElement.dataset[name] = select.value;
    try { localStorage.setItem(key, select.value); } catch { /* Keep this tab's preference. */ }
  });
}

preference("theme");
preference("density");
$("btn-passkey-login").onclick = () => run(doPasskeyLogin);
$("btn-oidc").onclick = () => {
  if (STATE.busy) return;
  try { sessionStorage.setItem("approval-query", location.search); }
  catch { return setBanner("Allow tab storage to preserve your request through sign-in.", "err"); }
  location.assign("/auth/oidc/login");
};
$("return-inbox").onclick = () => {
  if (STATE.busy) return;
  clearIntent();
  STATE.page = "queue";
  STATE.group = "review";
  display();
};
$("btn-logout").onclick = () => run(doLogout);
$("enroll").onsubmit = e => {
  e.preventDefault();
  if (STATE.ready) run(doEnrollPasskey);
};
$("btn-refresh").onclick = $("retry").onclick = () => refreshAll();
for (const btn of document.querySelectorAll("[data-page]")) {
  btn.onclick = () => {
    if (!STATE.ready || STATE.busy) return;
    clearIntent();
    STATE.page = btn.dataset.page;
    STATE.selected = null;
    $("requests").scrollTop = 0;
    if (STATE.page === "queue") STATE.group = "review";
    display();
    $("page-title").focus();
    if (["audit", "changes"].includes(STATE.page)) refreshAll();
  };
}
for (const btn of document.querySelectorAll("[data-group]")) {
  btn.onclick = () => {
    if (STATE.busy) return;
    offset = 0;
    STATE.group = btn.dataset.group;
    $("requests").scrollTop = 0;
    STATE.selected = null;
    display();
  };
}
$("activity-query").oninput = $("activity-state").onchange = () => {
  STATE.selected = null;
  renderInbox();
};
$("audit-query").oninput = $("audit-source").onchange = renderAudit;
narrow.addEventListener("change", () => { if (STATE.ready) renderInbox(); });
refreshAll();
setInterval(() => {
  if (!STATE.ready || STATE.busy) return;
  if (STATE.page === "queue") updateDeadlines();
  if (STATE.page === "changes" && STATE.changes?.session?.approval_deadline <= Date.now() / 1000 &&
      $("changes").querySelector("input:enabled")) renderChanges();
}, 1000);
setInterval(() => { if (STATE.ready && !STATE.refreshing && !document.hidden) refreshAll(); }, 15000);
document.addEventListener("visibilitychange", () => { if (STATE.ready && !document.hidden) refreshAll(); });
