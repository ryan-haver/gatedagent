"use strict";
// Run with Node and Playwright Chromium. All responses and authenticator prompts are simulated.
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const assets = path.resolve(__dirname, "../src/enclave_approval/static");
const now = Math.floor(Date.now() / 1000);
const credential = {
  credential_id: "sample-device", label: "Laptop", role: "owner",
  status: "ACTIVE", principal_id: "alex", sign_count: 3, created_at: now - 600,
};
const me = {
  authenticated: true, principal_id: "alex", auth_method: "passkey", display_name: "Primary",
  enclave_id: "primary", enclave_role: "primary", peer_kid: "primary-1", storage_backend: "SQLite",
  policy_digest: "c".repeat(64), is_estate_tracker: true, tracker_configured: true, hub_configured: true,
  can_review_estate: true, can_review_primary: true, can_activate_passkeys: true,
  credentials: [credential], oidc_enabled: true, known_principals: ["alex"],
};
const base = {
  plan_id: "pln_0000000000000001", enclave_id: "primary", action: "vm_power", plan_generation: 1,
  state: "PENDING_PRIMARY", stages_required: 1, stage1_expires_at: now + 540, updated_at: now,
  params_json: '{"operation":"restart","vmid":160}', execution_mode: "explicit_claim",
  params_sha256: "a".repeat(64), policy_digest: "c".repeat(64), registry_digest: "b".repeat(64),
};
const remote = {
  ...base, enclave_id: "studio", plan_id: "pln_0000000000000002", action: "public_exposure_open",
  public_hostname: "demo.example.com", params_json: '{"port":443,"protocol":"tcp"}', stages_required: 2,
  expires_at: now + 240, stage1_principal: "maya", state: "PENDING_SECONDARY",
  verified_against_chain: 1, exposure_expires_at: now + 7200, execution_mode: undefined,
};
const plans = [
  base, {...base, plan_id: "pln_0000000000000003", state: "EXECUTED"},
  {...base, plan_id: "pln_0000000000000004", action: "custom.db_cutover",
    params_json: '{"from":"orders-blue","to":"orders-green"}', stage1_expires_at: now + 840},
];
const events = [{...base, event_type: "PLAN_STAGED", event_id: "ev_1", seq: 1, chain_status: "OK",
  principal_id: "broker", occurred_at: now, event_hash: "e".repeat(64)}];
const change = {
  cs_id: "cs_1234567890abcdef", epoch: 1, state: "PENDING_APPROVAL", can_approve: true,
  title: "Deploy API", rationale: "Release", principal_id: "build-agent", approval_deadline: now + 600,
  completed_steps: 0, bundle_digest: "fixture",
  steps: [{step: 1, min_tier: "H1", domain: "fleet", tool: "promote_build", display: "Promote build 1",
    params: {build: 1}, target_key: "test/api"}],
  prefilled_terms: {granted_session_ttl_s: 900, granted_idle_timeout_s: 300,
    granted_idle_renewals_per_gap: 1, granted_max_amendments: 1},
};
const tracker = {
  heartbeats: [{enclave_id: "studio", status: "HEALTHY", last_seen_at: now, last_seq: 10, gap_detected: 0}],
  escalations: [remote, {...remote, plan_id: "pln_0000000000000005", delivery_status: "SUBMITTED", local_decision: "APPROVED_READY"}],
  events,
};
const origin = "https://approvals.test";
const posts = [];
let trackerDown = false;
let loseDecision = false, failRefresh = false;
async function serve(route) {
  const request = route.request();
  const url = new URL(request.url());
  if (url.origin !== origin) return route.abort();
  const asset = {"/": "portal.html", "/static/app.js": "app.js", "/static/app.css": "app.css"}[url.pathname];
  if (asset) {
    const body = fs.readFileSync(path.join(assets, asset), "utf8")
      .replaceAll("{display_name}", "Primary").replaceAll("{hostname}", "approvals.test");
    return route.fulfill({body, contentType: asset.endsWith("html") ? "text/html; charset=utf-8" :
      asset.endsWith("js") ? "text/javascript; charset=utf-8" : "text/css",
      headers: {"Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; form-action 'self'"}});
  }
  if (request.method() === "POST") {
    posts.push([url.pathname, request.postDataJSON()]);
    if (url.pathname === "/api/changes/finish") {
      change.state = "ACTIVE";
      change.idle_deadline = now + 300;
      change.session_not_after = now + 900;
      if (loseDecision) {
        failRefresh = true;
        return route.abort("connectionreset");
      }
    }
    if (url.pathname === "/api/auth/logout") me.authenticated = false;
    if (url.pathname === "/api/auth/passkey/finish") me.authenticated = true;
    if (url.pathname === "/api/passkeys/register/finish") {
      me.credentials = [credential];
      me.bootstrap_available = false;
      return route.fulfill({json: {ok: true, credential}});
    }
    if (url.pathname === "/api/passkeys/stepup/finish") {
      return route.fulfill({json: {ok: true, stepup_token: "example-step"}});
    }
    if (url.pathname.endsWith("/begin")) {
      return route.fulfill({json: {options: {challenge: "AQID", rpId: "approvals.test"}}});
    }
    if (url.pathname === "/api/approve/finish") base.state = "APPROVED_READY";
    if (url.pathname === "/api/tracker/stage2/finish") remote.delivery_status = "SUBMITTED";
    return route.fulfill({json: {ok: true, plan: base, delivery_status: "SUBMITTED"}});
  }
  if (url.pathname === "/api/me" && failRefresh) return route.abort();
  if (url.pathname === "/api/tracker" && trackerDown) return route.fulfill({status: 503, json: {ok: false}});
  if (url.pathname === "/auth/oidc/login") {
    me.authenticated = true;
    return route.fulfill({body: "Simulated provider"});
  }
  if (url.pathname === "/api/review") {
    const rows = url.searchParams.get("source") === "estate" ? tracker.escalations : plans;
    const plan = rows.find(p => p.plan_id === url.searchParams.get("plan"));
    return route.fulfill({json: {plan, version: "fixture"}});
  }
  const summaries = rows => rows.map(({params_json, ...row}) => ({...row, version: "fixture", has_params: true}));
  const data = {"/api/me": me, "/api/changes": url.searchParams.has("cs") ? {session: change} : {sessions: [change]}, "/api/plans": {plans: summaries(plans)}, "/api/audit": {events},
    "/api/tracker": {...tracker, escalations: summaries(tracker.escalations)}}[url.pathname];
  return data ? route.fulfill({json: data}) : route.abort();
}

async function verify(page) {
  const errors = [];
  page.on("pageerror", e => errors.push(e.message));
  await page.route("**/*", serve);
  await page.addInitScript(() => {
    // Dummy browser response for exercising the UI request shape only.
    navigator.credentials.create = async () => ({
      id: "sample", rawId: new ArrayBuffer(1), type: "public-key",
      response: {attestationObject: new ArrayBuffer(1), clientDataJSON: new ArrayBuffer(1)},
    });
    navigator.credentials.get = async () => ({
      id: "sample", rawId: new ArrayBuffer(1), type: "public-key",
      response: {authenticatorData: new ArrayBuffer(1), signature: new ArrayBuffer(1), clientDataJSON: new ArrayBuffer(1)},
    });
  });
  const nav = name => page.click('nav [data-page="' + name + '"]');
  const refresh = async () => {
    await page.waitForFunction(() => !document.querySelector("main[aria-busy]"));
    await page.evaluate(() => refreshAll());
  };
  const visible = selector => page.locator(selector).isVisible();
  const text = async selector => {
    if (selector.startsWith("#review")) await page.waitForSelector("#review h2");
    return page.locator(selector).innerText();
  };
  const size = width => page.setViewportSize({width, height: 850});
  await page.goto(origin);
  await page.waitForSelector("#review h2");
  assert.equal(await text("#count"), "3");
  assert.equal(await text("#review h2"), "Open public access");
  assert.equal(await text("#waiting-total"), "1");
  await page.click("#review summary");
  await page.focus("#review .primary");
  await refresh();
  assert(await visible("#review details[open]"));
  assert(await visible("#review .primary:focus"));
  assert((await text("#review pre")).includes("443"));
  await page.click("#review .danger");
  await page.keyboard.press("Escape");
  await refresh();
  assert.equal(posts.length, 0);
  await page.click('[data-group="waiting"]');
  assert.match(await text("#review"), /Awaiting confirmation/);
  assert(!await visible("#review button"));
  await page.click('[data-group="review"]');

  for (const width of [1280, 801, 768, 390, 320]) {
    await size(width);
    for (const name of ["queue", "activity", "enclaves", "audit", "passkeys", "settings"]) {
      await nav(name);
      if (name === "audit") await page.waitForSelector(".event");
      if (name === "queue") {
        await page.click("#review summary");
        const positions = await page.evaluate(() => {
          const list = document.querySelector(".request").getBoundingClientRect();
          const detail = document.querySelector("#review").getBoundingClientRect();
          const deny = document.querySelector("#review .danger").getBoundingClientRect();
          const approve = document.querySelector("#review .primary").getBoundingClientRect();
          return {
            stacked: detail.top >= list.bottom && detail.left === list.left,
            split: detail.left >= list.right,
            separated: deny.right <= approve.left || deny.bottom <= approve.top,
            touch: deny.height >= 44 && approve.height >= 44,
          };
        });
        assert(width <= 800 ? positions.stacked : positions.split);
        assert(positions.separated && positions.touch);
        assert.equal(await page.evaluate(() => document.querySelector("#review").parentElement.id),
          width <= 800 ? "requests" : "workspace");
      }
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), name + " overflow at " + width);
    }
  }
  await page.selectOption("#theme", "dark");
  await page.selectOption("#density", "compact");
  await page.reload();
  await page.waitForSelector("#review h2");
  assert.equal(await page.getAttribute("html", "data-theme"), "dark");
  assert.equal(await page.getAttribute("html", "data-density"), "compact");
  await page.locator(".request").first().click();
  assert(!await visible("#review"));
  await refresh();
  assert(!await visible("#review"));
  await page.locator(".request").first().click();
  assert(await visible("#review"));
  await size(1200);
  await nav("activity");
  await page.fill("#activity-query", "no matching records");
  assert(await visible("#requests .empty"));
  await page.fill("#activity-query", "vm_power");
  assert.match(await text("#review"), /Executed/);
  await nav("audit");
  await page.waitForSelector(".event");
  await page.selectOption("#audit-source", "estate");
  await page.fill("#audit-query", "not present");
  assert(await visible("#events .empty"));
  await page.fill("#audit-query", "broker");
  await page.click(".event summary");
  assert.match(await text("#events"), /Event hash/);

  await nav("queue");
  me.can_review_estate = false;
  await refresh();
  assert(!await visible("#review button"));
  me.can_review_estate = true;
  trackerDown = true;
  await refresh();
  assert(await visible("#tracker-warning"));
  assert.equal(await text("#count"), "2");
  assert(!await visible("#review .primary"));
  trackerDown = false;
  await refresh();
  await nav("queue");
  await page.waitForSelector("#review .primary");
  await page.evaluate(() => {
    const button = document.querySelector("#review .primary");
    button.click();
    button.click();
  });
  await page.waitForFunction(() => document.getElementById("count").textContent === "2");
  assert.equal(posts.length, 2);
  assert.deepEqual(posts[0], ["/api/tracker/stage2/begin", {
    plan_id: remote.plan_id, enclave_id: remote.enclave_id, params_sha256: remote.params_sha256,
  }]);
  assert.equal(posts[1][0], "/api/tracker/stage2/finish");
  assert.equal(posts[1][1].plan_id, remote.plan_id);
  assert(!await visible("#review .primary"));
  await page.locator(".request").first().click();
  await page.click("#review .primary");
  await page.waitForFunction(() => document.getElementById("count").textContent === "1");
  assert.deepEqual(posts[2], ["/api/approve/begin", {
    plan_id: base.plan_id, stage: "primary", params_sha256: base.params_sha256,
  }]);
  assert.equal(posts[3][0], "/api/approve/finish");
  await page.locator(".request").first().click();
  await page.click("#review .danger");
  await page.click("#confirm-action");
  await page.waitForFunction(() => document.getElementById("status-banner").textContent.includes("denied"));
  assert.equal(posts[4][0], "/api/plans/deny");

  me.is_estate_tracker = false;
  me.credentials = [];
  me.bootstrap_available = true;
  plans[2].state = "PENDING_SECONDARY";
  plans[2].stage2_expires_at = now + 600;
  await refresh();
  assert(!await visible("#estate-link"));
  await page.click('[data-group="waiting"]');
  assert.match(await text("#review"), /Withdraw request/);
  assert(!await visible("#review .primary"));
  await nav("passkeys");
  assert(await visible("#pk-bootstrap"));
  await page.fill("#pk-label", "My device");
  await refresh();
  assert.equal(await page.inputValue("#pk-label"), "My device");
  await page.fill("#pk-bootstrap", "sample-setup");
  await page.click("#btn-enroll-pk");
  await page.waitForSelector("#keys .device");
  assert.equal(posts.at(-1)[1].bootstrap_token, "sample-setup");
  assert.equal(await page.inputValue("#pk-bootstrap"), "");
  assert(!await visible("#pk-bootstrap"));
  await page.fill("#pk-label", "Backup");
  await page.click("#btn-enroll-pk");
  await page.waitForFunction(() => !document.querySelector("main[aria-busy]"));
  assert.deepEqual(posts.slice(-4).map(p => p[0]), [
    "/api/passkeys/stepup/begin", "/api/passkeys/stepup/finish",
    "/api/passkeys/register/begin", "/api/passkeys/register/finish",
  ]);
  assert.equal(posts.at(-1)[1].stepup_token, "example-step");
  await page.click("#keys .danger");
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector("main[aria-busy]"));
  assert.equal(posts.at(-1)[0], "/api/passkeys/register/finish");
  await page.click("#btn-logout");
  await page.waitForSelector("#login-card");
  assert.equal(await page.inputValue("#pk-label"), "");
  assert.equal(await page.locator(".request").count(), 0);
  assert(await visible("#btn-oidc"));
  await page.click("#btn-passkey-login");
  await page.waitForSelector("#app-shell");
  assert.equal(posts.at(-1)[0], "/api/auth/passkey/finish");
  assert(!await visible("#estate-link"));
  me.authenticated = false;
  await refresh();
  assert(await visible("#login-card"));
  assert.equal(await page.locator(".request").count(), 0);
  plans[2].stage1_principal = "alex";
  me.is_estate_tracker = true;
  me.credentials = [credential];
  base.state = "PENDING_PRIMARY";
  delete remote.delivery_status;
  await page.goto(origin + "/?plan=" + base.plan_id);
  await page.click("#btn-oidc");
  await page.waitForURL("**/auth/oidc/login");
  await page.goto(origin + "/#oidc-return");
  assert.match(await text("#review"), /Restart VM/);
  assert.equal(await page.locator(".request").count(), 1);
  await page.goto(origin + "/?plan=" + remote.plan_id + "&enclave=studio&stage=secondary");
  assert.match(await text("#review"), /Open public access/);
  plans.push({...base, plan_id: remote.plan_id});
  await page.goto(origin + "/?plan=" + remote.plan_id);
  await page.waitForSelector("#return-inbox");
  assert.match(await text("#link-message"), /Ambiguous/);
  assert.equal(await page.locator("#review button, .request").count(), 0);
  plans.pop();
  for (const query of ["?cs=cs_1234567890abcdef", "?plan=missing", "?plan=pln_0000000000000099",
    "?plan=" + base.plan_id + "&stage=secondary", "?plan=" + base.plan_id + "&plan=" + remote.plan_id]) {
    await page.goto(origin + "/" + query);
    await page.waitForSelector("#return-inbox");
    await refresh();
    assert.equal(await page.locator("#review button, .request").count(), 0);
  }
  await page.goto(origin + "/?plan=" + plans[1].plan_id);
  assert.match(await text("#review"), /Executed/);
  await page.goto(origin + "/?plan=" + plans[2].plan_id);
  assert.match(await text("#review"), /different approver/);
  assert.equal(await text("#count"), "0");
  credential.status = "PENDING";
  await page.goto(origin + "/?plan=" + base.plan_id);
  assert.match(await text("#review"), /active passkey/);
  credential.status = "ACTIVE";
  base.stage1_expires_at = Date.now() / 1000 + 2;
  await refresh();
  await page.waitForSelector("#review .primary");
  await page.waitForFunction(() => document.querySelector("#review").innerText.includes("window has closed"));
  assert.equal(await text("#count"), "0");
  assert(!await visible("#review .primary"));
  base.stage1_expires_at = now + 540;
  await page.click("#return-inbox");
  for (const size of [50, 500, 5000]) {
    plans.length = 0;
    for (let i = 0; i < size; i++) plans.push({...base, plan_id: "pln_" + (100+i).toString(16).padStart(16, "0")});
    const start = Date.now();
    await refresh();
    await nav("queue");
    await page.waitForSelector("#review h2");
    assert.equal(await page.locator(".request").count(), 50);
    await page.getByText("Next", {exact: true}).click();
    await page.waitForSelector("#review h2");
    const selected = await text("#review code");
    await refresh();
    assert.equal(await text("#review code"), selected);
    console.log(size, "requests, refresh + select + refresh (ms)", Date.now() - start);
  }
  me.session_review = true;
  plans.length = 1;
  await size(320);
  await page.goto(origin + "/?cs=" + change.cs_id);
  await page.waitForSelector("#changes .primary");
  assert.match(await text("#changes"), /Promote build 1/);
  const limit = page.locator("#changes [name=granted_session_ttl_s]");
  await limit.fill("600");
  await refresh();
  assert.equal(await limit.inputValue(), "600");
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  loseDecision = true;
  await page.click("#changes .primary");
  await page.waitForSelector("#retry");
  await page.waitForFunction(() => document.getElementById("status-banner").textContent.includes("Result unconfirmed"));
  failRefresh = false;
  await page.click("#retry");
  await page.waitForFunction(() => document.getElementById("changes").textContent.includes("Idle deadline"));
  assert.equal(posts.filter(([path]) => path === "/api/changes/finish").length, 1);
  await page.waitForSelector("#changes .primary", {state: "detached"});
  assert.deepEqual(posts.at(-2), ["/api/changes/begin", {cs_id: change.cs_id, epoch: 1,
    bundle_digest: "fixture", terms: {...change.prefilled_terms, granted_session_ttl_s: 600}}]);
  assert.equal(posts.at(-1)[0], "/api/changes/finish");
  change.state = "CANCEL_REQUIRED";
  change.lock_deadline = now + 60;
  await refresh();
  assert.match(await text("#changes"), /Cancel by/);
  assert.doesNotMatch(await text("#changes"), /Idle deadline/);
  while (events.length < 100) events.push({...events[0], event_id: "ev_" + (events.length + 1)});
  await nav("audit");
  await page.selectOption("#audit-source", "local");
  await page.waitForFunction(() => document.querySelectorAll("#events .event").length === 100);
  assert.deepEqual(errors, []);
}

(async () => {
  const browser = await chromium.launch({executablePath: process.env.CHROME || undefined});
  try {
    const page = await browser.newPage({offline: true});
    page.setDefaultTimeout(5000);
    await verify(page);
    console.log("Portal browser checks passed");
  } finally {
    await browser.close();
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
