const express = require("express");
const path = require("path");
const { spawn } = require("child_process");

const app = express();
const PORT = Number(process.env.UI_PORT || 8787);
const HOST = process.env.UI_HOST || "127.0.0.1";

app.use(express.json({ limit: "10mb" }));

app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  if (req.method === "OPTIONS") {
    res.status(204).end();
    return;
  }
  next();
});

app.use(express.static(path.join(__dirname, "public")));

let running = false;

const pick = (obj, key, fallback = "") => {
  const v = obj?.[key];
  return typeof v === "string" ? v : fallback;
};

const pickNumber = (obj, key, fallback) => {
  const raw = obj?.[key];
  const n = Number(raw);
  return Number.isFinite(n) ? n : fallback;
};

const pickObject = (obj, key, fallback = {}) => {
  const value = obj?.[key];
  if (!value || typeof value !== "object" || Array.isArray(value)) return fallback;
  return value;
};

const isSafeHttpUrl = (value) => {
  try {
    const u = new URL(value);
    if (u.protocol !== "http:" && u.protocol !== "https:") return false;
    return true;
  } catch {
    return false;
  }
};

const parseCustomHeaders = (value) => {
  if (!Array.isArray(value)) return {};
  const out = {};
  for (const item of value) {
    if (!item || typeof item !== "object") continue;
    const key = typeof item.key === "string" ? item.key.trim() : "";
    const headerValue = typeof item.value === "string" ? item.value : "";
    if (!key) continue;
    out[key] = headerValue;
  }
  return out;
};

app.post("/api/run-tests", (req, res) => {
  if (running) {
    res.status(409).send("A test run is already in progress.");
    return;
  }

  const mode = pick(req.body, "mode", "spam");
  const testCase = pick(req.body, "case", "");
  const apiEndpoint = pick(req.body, "apiEndpoint", "");
  const apiMode = pick(req.body, "apiMode", "");
  const phone = pick(req.body, "phone", "");
  const validToken = pick(req.body, "validToken", "");
  const replayCount = pickNumber(req.body, "replayCount", 20);
  const extraHeaders = parseCustomHeaders(req.body?.customHeaders);
  const payloadInput = pickObject(req.body, "payloadInput", {});

  if (apiEndpoint && !isSafeHttpUrl(apiEndpoint)) {
    res.status(400).send("Invalid apiEndpoint (must be http/https URL).");
    return;
  }

  const args = ["run-spam-tests.js"];
  if (testCase) args.push(`--case=${testCase}`);
  if (mode === "all") args.push("--all");
  if (mode === "browser") args.push("--browser");

  running = true;
  res.setHeader("Content-Type", "text/plain; charset=utf-8");
  res.setHeader("Cache-Control", "no-cache");
  res.setHeader("Connection", "keep-alive");

  const child = spawn(process.execPath, args, {
    cwd: __dirname,
    env: {
      ...process.env,
      ...(apiEndpoint ? { API_ENDPOINT: apiEndpoint } : {}),
      ...(apiMode ? { API_MODE: apiMode } : {}),
      ...(phone ? { PHONE: phone } : {}),
      ...(validToken ? { VALID_RECAPTCHA_TOKEN: validToken } : {}),
      ...(Object.keys(extraHeaders).length ? { EXTRA_HEADERS_JSON: JSON.stringify(extraHeaders) } : {}),
      ...(Object.keys(payloadInput).length ? { PAYLOAD_INPUT_JSON: JSON.stringify(payloadInput) } : {}),
      REPLAY_COUNT: String(replayCount),
    },
    stdio: ["ignore", "pipe", "pipe"],
  });

  const onData = (chunk) => res.write(chunk.toString());
  child.stdout.on("data", onData);
  child.stderr.on("data", onData);

  child.on("close", (code) => {
    res.write(`\n\n[done] exit_code=${code}\n`);
    res.end();
    running = false;
  });

  child.on("error", (err) => {
    res.write(`\n[error] ${err.message}\n`);
    res.end();
    running = false;
  });
});

app.listen(PORT, HOST, () => {
  console.log(`Test UI: http://${HOST}:${PORT}`);
});
