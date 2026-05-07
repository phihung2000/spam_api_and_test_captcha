const { chromium } = require("playwright");
const axios = require("axios");
const dotenv = require("dotenv");

dotenv.config();

const parseHeadersFromEnv = () => {
  const raw = process.env.EXTRA_HEADERS_JSON || "";
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    return Object.fromEntries(
      Object.entries(parsed).filter(
        ([k, v]) => typeof k === "string" && k.trim() && typeof v === "string",
      ),
    );
  } catch {
    return {};
  }
};

const parseObjectFromEnv = (envKey) => {
  const raw = process.env[envKey] || "";
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    return parsed;
  } catch {
    return {};
  }
};

const cfg = {
  targetUrl: process.env.TARGET_URL,
  apiEndpoint: process.env.API_ENDPOINT,
  apiMode: process.env.API_MODE || "resolve-phone",
  phone: process.env.PHONE || "0901234567",
  timeoutMs: Number(process.env.REQUEST_TIMEOUT_MS || 10000),
  burstCount: Number(process.env.BURST_COUNT || 20),
  concurrency: Number(process.env.CONCURRENCY || 10),
  clickCount: Number(process.env.CLICK_COUNT || 10),
  clickIntervalMs: Number(process.env.CLICK_INTERVAL_MS || 200),
  headless: (process.env.HEADLESS || "true").toLowerCase() !== "false",
  validToken: process.env.VALID_RECAPTCHA_TOKEN || "",
  replayCount: Number(process.env.REPLAY_COUNT || 20),
  maxPayloadSize: Number(process.env.MAX_PAYLOAD_SIZE || 8000),
  expectedBlockStatuses: (process.env.EXPECTED_BLOCK_STATUSES || "400,401,403,422,429")
    .split(",")
    .map((x) => Number(x.trim()))
    .filter((x) => Number.isFinite(x)),
  extraHeaders: parseHeadersFromEnv(),
  payloadInputJson: parseObjectFromEnv("PAYLOAD_INPUT_JSON"),
  phoneField: process.env.PHONE_FIELD || "phone",
  tokenField: process.env.TOKEN_FIELD || "recaptchaToken",
  labelField: process.env.LABEL_FIELD || "message",
};

const cli = new Set(process.argv.slice(2));
const runBrowserOnly = cli.has("--browser");
const runAll = cli.has("--all");
const caseArg = [...cli].find((x) => x.startsWith("--case="));
const selectedCase = caseArg ? caseArg.split("=")[1] : "";

const client = axios.create({
  timeout: cfg.timeoutMs,
  validateStatus: () => true,
});

const findings = [];
let currentSuite = "global";

const resetFindings = (suiteName) => {
  currentSuite = suiteName || "global";
  findings.length = 0;
};

const recordFinding = (name, detail) => {
  findings.push({ suite: currentSuite, name, detail });
};

const printFindings = () => {
  console.log("\n=== Security Findings ===");
  if (!findings.length) {
    console.log("✅ Khong phat hien lo hong ro rang theo rule expectation hien tai.");
    return;
  }

  console.log(`❌ Phat hien ${findings.length} diem yeu:`);
  findings.forEach((f, idx) => {
    console.log(`${idx + 1}. [${f.suite}] ${f.name} -> ${f.detail}`);
  });
};

const summarize = (label, statuses) => {
  const summary = statuses.reduce((acc, s) => {
    const k = String(s);
    acc[k] = (acc[k] || 0) + 1;
    return acc;
  }, {});
  console.log(`\n[${label}]`);
  console.table(summary);
};

const sendSms = async (payload) => {
  try {
    const res = await client.post(cfg.apiEndpoint, payload, {
      headers: cfg.extraHeaders,
    });
    return { status: res.status, data: res.data };
  } catch (e) {
    return { status: 0, data: e.message };
  }
};

const sendRaw = async ({ method = "POST", payload, headers = {} }) => {
  try {
    const res = await client.request({
      method,
      url: cfg.apiEndpoint,
      data: payload,
      headers: { ...cfg.extraHeaders, ...headers },
    });
    return { status: res.status, data: res.data };
  } catch (e) {
    return { status: 0, data: e.message };
  }
};

const evaluateBlocked = (status) => cfg.expectedBlockStatuses.includes(status);
const printExpectation = (name, status, expectBlocked = true) => {
  const ok = expectBlocked ? evaluateBlocked(status) : !evaluateBlocked(status);
  const icon = ok ? "✅" : "❌";
  const expected = expectBlocked ? `blocked [${cfg.expectedBlockStatuses.join(",")}]` : "not blocked";
  console.log(`${icon} ${name} -> status ${status} | expected ${expected}`);
  if (!ok) {
    recordFinding(name, `status=${status}, expected=${expected}`);
  }
  return ok;
};

const evaluateBulkExpectation = (name, statuses, expectBlocked = true) => {
  const unexpected = statuses.filter((s) => (expectBlocked ? !evaluateBlocked(s) : evaluateBlocked(s)));
  if (!unexpected.length) {
    console.log(`✅ ${name} -> all statuses matched expectation`);
    return true;
  }
  const expected = expectBlocked ? `blocked [${cfg.expectedBlockStatuses.join(",")}]` : "not blocked";
  console.log(`❌ ${name} -> ${unexpected.length}/${statuses.length} responses violated expectation (${expected})`);
  recordFinding(name, `${unexpected.length}/${statuses.length} violated expectation; sample=${unexpected.slice(0, 5).join(",")}`);
  return false;
};

const buildPayload = ({ phone, token, label }) => {
  const payload = { ...cfg.payloadInputJson };

  if (phone !== undefined) {
    payload[cfg.phoneField] = phone;
  }

  // undefined = simulate missing token field.
  if (token === undefined) {
    delete payload[cfg.tokenField];
  } else {
    payload[cfg.tokenField] = token;
  }

  // Keep old behavior for non resolve-phone mode unless label field is preconfigured.
  if (label !== undefined && (cfg.apiMode !== "resolve-phone" || cfg.labelField in payload)) {
    payload[cfg.labelField] = label;
  }

  return payload;
};

const testNoToken = async () => {
  const payload = buildPayload({ phone: cfg.phone, token: undefined, label: "no-token" });
  const r = await sendSms(payload);
  printExpectation("No token", r.status, true);
};

const testEmptyToken = async () => {
  const payload = buildPayload({ phone: cfg.phone, token: "", label: "empty-token" });
  const r = await sendSms(payload);
  printExpectation("Empty token", r.status, true);
};

const testMalformedToken = async () => {
  const payload = buildPayload({ phone: cfg.phone, token: "fake.token.value", label: "bad-token" });
  const r = await sendSms(payload);
  printExpectation("Malformed token", r.status, true);
};

const testFakeTokenMatrix = async () => {
  const fakeTokens = [
    "fake.token.value",
    "ya29.invalid",
    "03AFcWeA-invalid-token",
    "x".repeat(32),
    "x".repeat(2048),
  ];
  const statuses = [];
  console.log("\n[Fake token details]");
  for (const token of fakeTokens) {
    const payload = buildPayload({ phone: cfg.phone, token, label: "fake-matrix" });
    const r = await sendSms(payload);
    statuses.push(r.status);
    const tokenPreview = token.length > 80 ? `${token.slice(0, 80)}...` : token;
    console.log(`token="${tokenPreview}" (len=${token.length}) -> status ${r.status}`);
  }
  summarize("Fake token matrix", statuses);
  evaluateBulkExpectation("Fake token matrix", statuses, true);
};

const testNullToken = async () => {
  const payload = buildPayload({ phone: cfg.phone, token: null, label: "null-token" });
  const r = await sendSms(payload);
  printExpectation("Null token", r.status, true);
};

const testWhitespaceToken = async () => {
  const payload = buildPayload({ phone: cfg.phone, token: "   ", label: "ws-token" });
  const r = await sendSms(payload);
  printExpectation("Whitespace token", r.status, true);
};

const testMissingPhone = async () => {
  const payload = buildPayload({ phone: "", token: "fake-token", label: "missing-phone" });
  const r = await sendSms(payload);
  printExpectation("Missing phone", r.status, true);
};

const testInvalidPhoneFormats = async () => {
  const phones = ["abc", "123", "+999999999999999999", "09012<script>"];
  const statuses = [];
  for (const p of phones) {
    const payload = buildPayload({ phone: p, token: "fake-token", label: "invalid-phone" });
    const r = await sendSms(payload);
    statuses.push(r.status);
  }
  summarize("Invalid phone formats", statuses);
};

const testReplayToken = async () => {
  if (!cfg.validToken) {
    console.log("Replay token -> skipped (set VALID_RECAPTCHA_TOKEN in .env)");
    return;
  }
  const first = await sendSms(buildPayload({ phone: cfg.phone, token: cfg.validToken, label: "replay-1" }));
  const second = await sendSms(buildPayload({ phone: cfg.phone, token: cfg.validToken, label: "replay-2" }));
  printExpectation("Replay first (baseline)", first.status, false);
  printExpectation("Replay second (must block)", second.status, true);
};

const testReplayTokenManyTimes = async () => {
  if (!cfg.validToken) {
    console.log("Replay many -> skipped (set VALID_RECAPTCHA_TOKEN in .env)");
    return;
  }
  const statuses = [];
  for (let i = 0; i < cfg.replayCount; i += 1) {
    const payload = buildPayload({ phone: cfg.phone, token: cfg.validToken, label: `replay-many-${i}` });
    const r = await sendSms(payload);
    statuses.push(r.status);
  }
  summarize(`Replay same token x${cfg.replayCount} (sequential)`, statuses);
  evaluateBulkExpectation(`Replay same token x${cfg.replayCount} (sequential)`, statuses, true);
};

const testReplayTokenConcurrent = async () => {
  if (!cfg.validToken) {
    console.log("Replay concurrent -> skipped (set VALID_RECAPTCHA_TOKEN in .env)");
    return;
  }
  const jobs = Array.from({ length: cfg.replayCount }, (_, i) =>
    sendSms(buildPayload({ phone: cfg.phone, token: cfg.validToken, label: `replay-concurrent-${i}` })),
  );
  const results = await Promise.all(jobs);
  summarize(`Replay same token x${cfg.replayCount} (concurrent)`, results.map((x) => x.status));
  evaluateBulkExpectation(
    `Replay same token x${cfg.replayCount} (concurrent)`,
    results.map((x) => x.status),
    true,
  );
};

const testHttpMethodAbuse = async () => {
  const methods = ["GET", "PUT", "PATCH", "DELETE"];
  const statuses = [];
  for (const method of methods) {
    const r = await sendRaw({
      method,
      payload: buildPayload({ phone: cfg.phone, token: "fake-token", label: "method-abuse" }),
    });
    statuses.push(r.status);
  }
  summarize("HTTP method abuse", statuses);
};

const testHeaderAbuse = async () => {
  const scenarios = [
    { name: "No content-type", headers: {} },
    { name: "Text content-type", headers: { "Content-Type": "text/plain" } },
    { name: "Fake forwarded ip", headers: { "X-Forwarded-For": "1.2.3.4" } },
    { name: "Bot user-agent", headers: { "User-Agent": "python-requests/2.31.0 bot" } },
  ];
  const statuses = [];
  for (const s of scenarios) {
    const r = await sendRaw({
      method: "POST",
      payload: buildPayload({ phone: cfg.phone, token: "fake-token", label: s.name }),
      headers: s.headers,
    });
    statuses.push(r.status);
  }
  summarize("Header abuse scenarios", statuses);
};

const testPayloadFuzz = async () => {
  const huge = "A".repeat(cfg.maxPayloadSize);
  const cases = [
    buildPayload({ phone: cfg.phone, token: huge, label: "huge-token" }),
    { phone: cfg.phone, recaptchaToken: { nested: "obj" } },
    { phone: ["0901"], recaptchaToken: "fake-token" },
    { phone: cfg.phone, recaptchaToken: "fake-token", extra: huge },
  ];
  const statuses = [];
  for (const payload of cases) {
    const r = await sendSms(payload);
    statuses.push(r.status);
  }
  summarize("Payload fuzz", statuses);
};

const testSlowSpamWindow = async () => {
  const statuses = [];
  for (let i = 0; i < Math.min(cfg.burstCount, 30); i += 1) {
    const payload = buildPayload({ phone: cfg.phone, token: "fake-token", label: `slow-${i}` });
    const r = await sendSms(payload);
    statuses.push(r.status);
    await new Promise((res) => setTimeout(res, 300));
  }
  summarize("Slow spam window", statuses);
};

const burstSinglePhone = async () => {
  const statuses = [];
  for (let i = 0; i < cfg.burstCount; i += 1) {
    const payload = buildPayload({ phone: cfg.phone, token: "fake-token", label: `burst-${i}` });
    const r = await sendSms(payload);
    statuses.push(r.status);
  }
  summarize(`Burst single phone (${cfg.burstCount})`, statuses);
};

const highConcurrency = async () => {
  const slots = Array.from({ length: cfg.burstCount }, (_, i) => i);
  const workers = Array.from({ length: Math.max(1, cfg.concurrency) }, async () => {
    const out = [];
    while (slots.length) {
      const i = slots.pop();
      if (i === undefined) break;
      const payload = buildPayload({ phone: cfg.phone, token: "fake-token", label: `concurrent-${i}` });
      const r = await sendSms(payload);
      out.push(r.status);
    }
    return out;
  });
  const results = (await Promise.all(workers)).flat();
  summarize(`High concurrency (${cfg.burstCount} req / ${cfg.concurrency} workers)`, results);
};

const rotatePhoneSpam = async () => {
  const statuses = [];
  for (let i = 0; i < cfg.burstCount; i += 1) {
    const suffix = String(i % 1000).padStart(3, "0");
    const phone = `${cfg.phone.slice(0, -3)}${suffix}`;
    const payload = buildPayload({ phone, token: "fake-token", label: `rotate-${i}` });
    const r = await sendSms(payload);
    statuses.push(r.status);
  }
  summarize(`Rotate phone spam (${cfg.burstCount})`, statuses);
};

const browserRapidClick = async () => {
  console.log("\n[Browser rapid click]");
  const browser = await chromium.launch({ headless: cfg.headless });
  const context = await browser.newContext();
  const page = await context.newPage();
  try {
    await page.goto(cfg.targetUrl, { waitUntil: "domcontentloaded", timeout: cfg.timeoutMs });
    await page.fill('input[name="phone"]', cfg.phone).catch(() => {});

    for (let i = 0; i < cfg.clickCount; i += 1) {
      await page.click("#btn-send-sms").catch(() => {});
      process.stdout.write(`click ${i + 1}/${cfg.clickCount}\r`);
      await page.waitForTimeout(cfg.clickIntervalMs);
    }
    console.log("");

    const challengeVisible = await page
      .isVisible('iframe[title*="recaptcha"], iframe[src*="recaptcha"]')
      .catch(() => false);
    console.log("Challenge visible ->", challengeVisible ? "YES" : "NO");
  } finally {
    await browser.close();
  }
};

const runApiSuite = async () => {
  resetFindings("api-suite");
  console.log("=== API spam suite ===");
  console.log("Endpoint:", cfg.apiEndpoint, "| Mode:", cfg.apiMode);
  if (Object.keys(cfg.extraHeaders).length) {
    console.log("Custom headers:", Object.keys(cfg.extraHeaders).join(", "));
  }
  await testNoToken();
  await testEmptyToken();
  await testMalformedToken();
  await testFakeTokenMatrix();
  await testNullToken();
  await testWhitespaceToken();
  await testMissingPhone();
  await testInvalidPhoneFormats();
  await testReplayToken();
  await testReplayTokenManyTimes();
  await testReplayTokenConcurrent();
  await testHttpMethodAbuse();
  await testHeaderAbuse();
  await testPayloadFuzz();
  await burstSinglePhone();
  await highConcurrency();
  await rotatePhoneSpam();
  await testSlowSpamWindow();
  printFindings();
};

const runFakeTokenSuite = async () => {
  resetFindings("fake-token-suite");
  console.log("=== CASE: fake-token-suite ===");
  if (Object.keys(cfg.extraHeaders).length) {
    console.log("Custom headers:", Object.keys(cfg.extraHeaders).join(", "));
  }
  await testNoToken();
  await testEmptyToken();
  await testMalformedToken();
  await testFakeTokenMatrix();
  await testNullToken();
  await testWhitespaceToken();
  printFindings();
};

const runReplayOneTokenSuite = async () => {
  resetFindings("replay-one-token");
  console.log("=== CASE: replay-one-token ===");
  if (Object.keys(cfg.extraHeaders).length) {
    console.log("Custom headers:", Object.keys(cfg.extraHeaders).join(", "));
  }
  await testReplayToken();
  await testReplayTokenManyTimes();
  await testReplayTokenConcurrent();
  printFindings();
};

const runSingleCase = async (name) => {
  const cases = {
    "fake-token-suite": runFakeTokenSuite,
    "replay-one-token": runReplayOneTokenSuite,
    "api-suite": runApiSuite,
    browser: browserRapidClick,
  };
  const runner = cases[name];
  if (!runner) {
    console.error(`Unknown case: ${name}`);
    console.error(`Available cases: ${Object.keys(cases).join(", ")}`);
    process.exit(2);
  }
  await runner();
};

const main = async () => {
  if (selectedCase) {
    await runSingleCase(selectedCase);
    return;
  }
  if (!runBrowserOnly) await runApiSuite();
  if (runBrowserOnly || runAll) await browserRapidClick();
};

main().catch((e) => {
  console.error("Test suite failed:", e);
  process.exit(1);
});
