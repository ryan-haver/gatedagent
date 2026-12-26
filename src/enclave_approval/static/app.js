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
    b.className = "status-bar hidden";
    b.textContent = "";
    return;
  }
  b.className = "status-bar " + (kind || "");
  b.textContent = msg;
}

async function api(method, path, body) {
  const opts = {
    method,
    credentials: "same-origin",
    headers: { Accept: "application/json" },
  };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const resp = await fetch(path, opts);
  const data = await resp.json().catch(() => ({ ok: false, error_code: "HTTP_" + resp.status }));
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

const STATE = { me: null, tab: "queue" };

function selectTab(tab) {
  STATE.tab = tab;
  for (const name of ["queue", "passkeys", "tracker"]) {
    const sec = document.getElementById("sec-" + name);
    const btn = document.getElementById("tab-" + name);
    if (sec) sec.classList.toggle("hidden", name !== tab);
    if (btn) btn.classList.toggle("active", name === tab);
  }
}

async function doPasskeyLogin() {
  try {
    setBanner("Tap your passkey to sign in locally (works offline without OIDC)...", "");
    const principal = (document.getElementById("login-principal").value || "").trim();
    const begin = await api("POST", "/api/auth/passkey/begin", { principal_id: principal });
    const cred = await navigator.credentials.get({ publicKey: decodePublicKeyOptions(begin.options) });
    await api("POST", "/api/auth/passkey/finish", serializeAssertion(cred));
    setBanner("Signed in with local WebAuthn passkey.", "ok");
    await refreshAll();
  } catch (err) {
    setBanner("Passkey sign-in failed: " + err.message, "err");
  }
}

async function doLogout() {
  try {
    await api("POST", "/api/auth/logout", {});
    setBanner("Signed out.", "ok");
    await refreshAll();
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
      setBanner("Step 1/2: Verify an existing ACTIVE passkey to authorize enrolling a new passkey...", "");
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
      setBanner("Passkey enrolled as PENDING_ACTIVATION. An administrator must activate it before it can approve actions.", "ok");
    } else {
      setBanner("Passkey enrolled and ACTIVE.", "ok");
    }
    await refreshAll();
  } catch (err) {
    setBanner("Passkey enrollment failed: " + err.message, "err");
  }
}

async function doActivatePasskey(credId) {
  try {
    setBanner("Tap your ACTIVE admin passkey to activate credential...", "");
    const sb = await api("POST", "/api/passkeys/stepup/begin", {});
    const scred = await navigator.credentials.get({ publicKey: decodePublicKeyOptions(sb.options) });
    const sf = await api("POST", "/api/passkeys/stepup/finish", serializeAssertion(scred));
    await api("POST", "/api/passkeys/activate", { credential_id: credId, stepup_token: sf.stepup_token });
    setBanner("Passkey activated.", "ok");
    await refreshAll();
  } catch (err) {
    setBanner("Activation failed: " + err.message, "err");
  }
}

async function doRevokePasskey(credId) {
  try {
    setBanner("Tap your ACTIVE passkey to confirm revocation...", "");
    const sb = await api("POST", "/api/passkeys/stepup/begin", {});
    const scred = await navigator.credentials.get({ publicKey: decodePublicKeyOptions(sb.options) });
    const sf = await api("POST", "/api/passkeys/stepup/finish", serializeAssertion(scred));
    await api("POST", "/api/passkeys/revoke", { credential_id: credId, stepup_token: sf.stepup_token });
    setBanner("Passkey revoked and sessions invalidated.", "ok");
    await refreshAll();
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
    setBanner("Approved! Plan " + plan.plan_id + " is now " + fin.plan.state + ".", "ok");
    await refreshAll();
  } catch (err) {
    setBanner("Approval failed: " + err.message, "err");
  }
}

async function doDenyOrCancel(planId, decision) {
  try {
    await api("POST", "/api/plans/" + decision, { plan_id: planId, reason: "operator_" + decision });
    setBanner("Plan " + planId + " marked " + decision.toUpperCase() + ".", "ok");
    await refreshAll();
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
    setBanner("Stage 2 APPROVED for " + esc.enclave_id + " (" + esc.plan_id + ") — status: " + dStat + " (awaiting origin enclave confirmation).", "ok");
    await refreshAll();
  } catch (err) {
    setBanner("Stage 2 approval failed: " + err.message, "err");
  }
}

async function doStage2Deny(esc) {
  try {
    const fin = await api("POST", "/api/tracker/stage2/deny", { plan_id: esc.plan_id, enclave_id: esc.enclave_id });
    const dStat = fin.delivery_status || fin.hub_state || "SUBMITTED";
    setBanner("Stage 2 DENIED for " + esc.enclave_id + " (" + esc.plan_id + ") — status: " + dStat + ".", "ok");
    await refreshAll();
  } catch (err) {
    setBanner("Stage 2 deny failed: " + err.message, "err");
  }
}

function routeSummary(route) {
  return route.instance_name + " (" + route.game + ") · " + route.public_hostname + ":" +
    route.public_port + " / " + route.protocol.toUpperCase() + " → " +
    route.backend_ip + ":" + route.backend_port;
}

function buildPlanDetailCell(p) {
  const td = el("td");
  const primary = [p.public_hostname, p.slot_id].filter(Boolean).join(" / ");
  if (primary) td.appendChild(el("div", { className: "plan-target" }, primary));
  const detailLines = [
    "params: " + (p.params_json || "{}"),
    p.registry_digest ? "registry: " + p.registry_digest : "",
    p.exposure_expires_at ? "lease_exp: " + fmtTime(p.exposure_expires_at) : "",
    p.policy_digest ? "policy_digest: " + p.policy_digest : "",
    "plan_digest: " + (p.params_sha256 || ""),
  ].filter(Boolean);
  td.appendChild(el("pre", { className: "plan-params" }, detailLines.join("\n")));
  return td;
}

function renderPlans(plans) {
  const tbody = document.getElementById("plans-body");
  tbody.replaceChildren();
  if (!plans.length) {
    const tr = el("tr");
    tr.appendChild(el("td", { colspan: 7, className: "muted" }, "No approval plans in this enclave."));
    tbody.appendChild(tr);
    return;
  }
  for (const p of plans) {
    const tr = el("tr", {tabindex: "-1", id: "review-" + p.enclave_id + "/" + p.plan_id + "/primary"});
    tr.appendChild(el("td", null, p.plan_id));
    tr.appendChild(el("td", null, p.action));
    tr.appendChild(buildPlanDetailCell(p));
    const stTd = el("td");
    stTd.appendChild(el("span", { className: "pill " + p.state }, p.state));
    tr.appendChild(stTd);
    tr.appendChild(el("td", null, p.stage1_principal || "—"));
    tr.appendChild(el("td", null, p.stage2_principal || (p.stages_required === 2 ? "pending" : "n/a")));
    const actTd = el("td");
    const pending = ["PENDING_PRIMARY", "PENDING_SECONDARY"].includes(p.state);
    if (p.state === "PENDING_SECONDARY" && !STATE.me.is_estate_tracker) {
      actTd.appendChild(el("span", null, "Waiting for secondary approval in primary tracker "));
      actTd.appendChild(el("button", {className: "btn danger sm",
        onClick: () => doDenyOrCancel(p.plan_id, "cancel")}, "Withdraw"));
    } else if (pending) {
      const grp = el("div", { className: "row" });
      grp.appendChild(el("button", { className: "btn ok sm", onClick: () => doApprovePlan(p) }, "Approve (Passkey)"));
      grp.appendChild(el("button", { className: "btn danger sm", onClick: () => doDenyOrCancel(p.plan_id, "deny") }, "Deny"));
      actTd.appendChild(grp);
    } else {
      actTd.appendChild(el("span", { className: "muted" }, fmtTime(p.updated_at)));
    }
    tr.appendChild(actTd);
    tbody.appendChild(tr);
  }
}

function renderPasskeys(me) {
  const tbody = document.getElementById("pk-body");
  tbody.replaceChildren();
  const creds = me.credentials || [];
  if (!creds.length) {
    const tr = el("tr");
    tr.appendChild(el("td", { colspan: 6, className: "muted" }, "No passkeys enrolled yet. Use Enroll New Passkey above."));
    tbody.appendChild(tr);
    return;
  }
  for (const c of creds) {
    const tr = el("tr");
    tr.appendChild(el("td", null, c.principal_id + " (" + c.role + ")"));
    tr.appendChild(el("td", null, c.label));
    tr.appendChild(el("td", null, c.credential_id.slice(0, 16) + "..."));
    const stTd = el("td");
    stTd.appendChild(el("span", { className: "pill " + c.status }, c.status));
    tr.appendChild(stTd);
    tr.appendChild(el("td", null, String(c.sign_count)));
    const actTd = el("td");
    const grp = el("div", { className: "row" });
    if (c.status === "PENDING_ACTIVATION" && me.can_activate_passkeys) {
      grp.appendChild(el("button", { className: "btn ok sm", onClick: () => doActivatePasskey(c.credential_id) }, "Activate"));
    }
    if (c.status !== "REVOKED") {
      grp.appendChild(el("button", { className: "btn danger sm", onClick: () => doRevokePasskey(c.credential_id) }, "Revoke"));
    }
    actTd.appendChild(grp);
    tr.appendChild(actTd);
    tbody.appendChild(tr);
  }
}

function renderTracker(trData) {
  const strip = document.getElementById("hb-strip");
  strip.replaceChildren();
  for (const h of trData.heartbeats || []) {
    const card = el("div", { className: "hb-card" });
    card.appendChild(el("div", { className: "hb-title" }, h.enclave_id.toUpperCase()));
    const ok = h.status === "HEALTHY";
    card.appendChild(el("span", { className: "badge " + (ok ? "ok" : "warn") }, h.status));
    card.appendChild(el("div", { className: "meta" }, "Last seq: " + h.last_seq + " · Age: " + h.age_s + "s · Gap: " + (h.gap_detected ? "YES" : "0")));
    strip.appendChild(card);
  }

  const eBody = document.getElementById("esc-body");
  eBody.replaceChildren();
  const escs = trData.escalations || [];
  if (!escs.length) {
    const tr = el("tr");
    tr.appendChild(el("td", { colspan: 6, className: "muted" }, "No cross-enclave escalations."));
    eBody.appendChild(tr);
  } else {
    for (const e of escs) {
      const tr = el("tr", {tabindex: "-1", id: "review-" + e.enclave_id + "/" + e.plan_id + "/secondary"});
      tr.appendChild(el("td", null, e.enclave_id));
      tr.appendChild(el("td", null, e.plan_id));
      const dTd = buildPlanDetailCell(e);
      dTd.prepend(el("div", { className: "hb-title" }, e.action));
      tr.appendChild(dTd);
      tr.appendChild(el("td", null, e.stage1_principal));
      const stTd = el("td");
      stTd.appendChild(el("span", { className: "pill " + e.state }, e.state));
      if (e.delivery_status) {
        stTd.appendChild(el("div", { className: "meta" }, e.delivery_status + (e.local_decision ? " (" + e.local_decision + ")" : "")));
      }
      tr.appendChild(stTd);
      const actTd = el("td");
      const unavailable = e.state === "PENDING_SECONDARY" && !e.delivery_status && gameReviewMessage(e, true);
      if (unavailable) {
        actTd.appendChild(el("span", {className: "muted"}, unavailable));
      } else if (e.state === "PENDING_SECONDARY" && !e.delivery_status) {
        const grp = el("div", { className: "row" });
        grp.appendChild(el("button", { className: "btn ok sm", onClick: () => doStage2Approve(e) }, "Approve Stage 2 (Passkey)"));
        grp.appendChild(el("button", { className: "btn danger sm", onClick: () => doStage2Deny(e) }, "Deny"));
        actTd.appendChild(grp);
      } else if (e.delivery_status && e.state === "PENDING_SECONDARY") {
        actTd.appendChild(el("span", { className: "muted" }, e.delivery_status));
      } else {
        actTd.appendChild(el("span", { className: "muted" }, fmtTime(e.updated_at)));
      }
      tr.appendChild(actTd);
      eBody.appendChild(tr);
    }
  }

  const evBody = document.getElementById("tracker-body");
  evBody.replaceChildren();
  for (const ev of (trData.events || []).slice(0, 40)) {
    const tr = el("tr");
    tr.appendChild(el("td", null, ev.enclave_id));
    tr.appendChild(el("td", null, String(ev.seq)));
    tr.appendChild(el("td", null, ev.plan_id));
    tr.appendChild(el("td", null, ev.event_type));
    tr.appendChild(el("td", null, ev.principal_id));
    tr.appendChild(el("td", null, (ev.author_kid || "—") + " / " + (ev.signer_kid || "—")));
    const cTd = el("td");
    cTd.appendChild(el("span", { className: "pill " + ev.chain_status }, ev.chain_status));
    tr.appendChild(cTd);
    tr.appendChild(el("td", null, fmtTime(ev.occurred_at)));
    evBody.appendChild(tr);
  }
}

async function refreshAll() {
  try {
    const me = await api("GET", "/api/me");
    STATE.me = me;
    document.getElementById("login-card").classList.toggle("hidden", !!me.authenticated);
    document.getElementById("app-shell").classList.toggle("hidden", !me.authenticated);
    document.getElementById("btn-oidc").classList.toggle("hidden", !me.oidc_enabled);

    const userBadge = document.getElementById("user-badge");
    if (me.authenticated) {
      userBadge.textContent = me.principal_id + " (" + me.auth_method + ")";
      userBadge.className = "badge ok";
      document.getElementById("btn-logout").classList.remove("hidden");
      const bootEl = document.getElementById("pk-bootstrap");
      if (bootEl) bootEl.classList.toggle("hidden", !me.bootstrap_available);
      const plansRes = await api("GET", "/api/plans");
      renderPlans(plansRes.plans || []);
      renderPasskeys(me);
      const tabTr = document.getElementById("tab-tracker");
      if (me.is_estate_tracker) {
        tabTr.classList.remove("hidden");
        const trData = await api("GET", "/api/tracker");
        renderTracker(trData);
      } else {
        tabTr.classList.add("hidden");
      }
      for (const table of document.querySelectorAll("#sec-queue table, #sec-tracker table")) {
        const labels = [...table.querySelectorAll("thead th")].map(th => th.textContent);
        for (const row of table.querySelectorAll("tbody tr")) {
          [...row.cells].forEach((cell, i) => {
            if (cell.colSpan === 1) cell.dataset.label = labels[i];
          });
        }
      }
    } else {
      userBadge.textContent = "Not signed in";
      userBadge.className = "badge";
      document.getElementById("btn-logout").classList.add("hidden");
      const sel = document.getElementById("login-principal");
      if (!sel.options.length && Array.isArray(me.known_principals)) {
        for (const p of me.known_principals) {
          sel.appendChild(el("option", { value: p }, p));
        }
      }
    }
  } catch (err) {
    setBanner("Portal status error: " + err.message, "err");
  }
}

window.addEventListener("DOMContentLoaded", () => {
  document.getElementById("btn-passkey-login").addEventListener("click", doPasskeyLogin);
  document.getElementById("btn-oidc").addEventListener("click", () => { window.location.href = "/auth/oidc/login"; });
  document.getElementById("btn-logout").addEventListener("click", doLogout);
  document.getElementById("btn-enroll-pk").addEventListener("click", doEnrollPasskey);
  document.getElementById("btn-refresh").addEventListener("click", refreshAll);
  document.getElementById("tab-queue").addEventListener("click", () => selectTab("queue"));
  document.getElementById("tab-passkeys").addEventListener("click", () => selectTab("passkeys"));
  document.getElementById("tab-tracker").addEventListener("click", () => selectTab("tracker"));
  refreshAll();
  setInterval(() => { if (STATE.me && STATE.me.authenticated) refreshAll(); }, 15000);
});
