import http from "node:http";
import assert from "node:assert/strict";
import { once } from "node:events";
import { setTimeout as sleep } from "node:timers/promises";
import { spawnSync } from "node:child_process";

// Only this local test child is cleaned. Bun may read ambient proxy variables
// at startup, so changing them after import could mask the very behavior tested.
const proxyKeys = Object.keys(process.env).filter(key => /^(?:https?|all|no)_proxy$|^pi_proxy(?:_|$)/i.test(key));
if (!process.argv.includes("--serve") && proxyKeys.length) {
  const env = { ...process.env };
  for (const key of proxyKeys) delete env[key];
  const child = spawnSync(process.execPath, [process.argv[1]!], { env, stdio: "inherit" });
  process.exit(child.status ?? 1);
}

const servers: http.Server[] = [];
async function listen(handler: http.RequestListener) {
  const server = http.createServer(handler);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  servers.push(server);
  return new URL("http://127.0.0.1:" + server.address().port);
}
let model = 0, proxy = 0, tool = 0, cancelled = false;
let finish: (() => void) | undefined;
const serving = process.argv.includes("--serve");
const origin = await listen((req, res) => {
  if (serving && req.url === "/alternate/v1/chat/completions" && req.headers["x-proof-proxy"] !== "1") {
    assert.equal(req.method, "POST");
    assert.equal(req.headers.authorization, "Bearer synthetic-alternate-only");
    assert.equal(req.headers["proxy-authorization"], undefined);
    console.log("direct alternate model request");
    req.resume();
    res.writeHead(200, { "content-type": "text/event-stream" });
    const data = (delta: Record<string, string>, finish_reason: string | null) => "data: " + JSON.stringify({
      id: "alternate-proof", object: "chat.completion.chunk", created: 1,
      model: "synthetic", choices: [{ index: 0, delta, finish_reason }],
    }) + "\n\n";
    res.end(data({ role: "assistant", content: "Alternate direct." }, null) +
      data({}, "stop") + "data: [DONE]\n\n");
    return;
  }
  if (serving && req.headers["x-proof-proxy"] !== "1") {
    console.log("direct fixture request rejected:", req.method, req.url);
    res.writeHead(403).end();
    return;
  }
  model++;
  assert.equal(req.headers["x-proof-proxy"], "1");
  res.writeHead(200, { "content-type": "text/event-stream" });
  if (serving) {
    assert.equal(req.headers.authorization, "Bearer synthetic-only");
    req.resume();
    const frame = (delta: Record<string, string>, finish_reason: string | null) => "data: " + JSON.stringify({
      id: "local-proof", object: "chat.completion.chunk", created: 1,
      model: "synthetic", choices: [{ index: 0, delta, finish_reason }],
    }) + "\n\n";
    res.write(frame({ role: "assistant", content: "Local " }, null));
    const timer = setTimeout(() => {
      res.write(frame({ content: "proof." }, null));
      res.end(frame({}, "stop") + "data: [DONE]\n\n");
    }, 100);
    res.on("close", () => clearTimeout(timer));
    console.log("synthetic model request:", model);
    return;
  }
  res.write("data: first\n\n");
  if (req.url === "/abort") {
    res.on("close", () => { cancelled = true; });
  } else {
    finish = () => res.end("data: second\n\n");
  }
});
const tools = await listen((_req, res) => { tool++; res.end("direct"); });
const gateway = await listen((req, res) => {
  proxy++;
  const target = new URL(req.url);
  if (target.origin !== origin.origin) { res.writeHead(403).end(); return; }
  const upstream = http.request(target, {
    method: req.method,
    headers: { ...req.headers, "x-proof-proxy": "1" },
  }, response => {
    res.writeHead(response.statusCode, response.headers);
    response.pipe(res);
  });
  upstream.on("error", err => res.destroy(err));
  res.on("close", () => upstream.destroy());
  req.pipe(upstream);
});
function request(path: string, signal: AbortSignal) {
  const target = new URL(path, origin);
  if (globalThis.Bun) {
    return fetch(target, { method: "POST", proxy: gateway.href, signal,
      redirect: "error" }).then(res => res.body);
  }
  return new Promise((resolve, reject) => {
    const req = http.request(gateway, {
      method: "POST", path: target.href, signal,
      headers: { host: target.host },
    }, resolve);
    req.on("error", reject);
    req.end();
  });
}
if (serving) {
  console.log("VOMP_TEST_MODEL_URL=" + origin.href);
  console.log("VOMP_TEST_PROXY_URL=" + gateway.href);
  console.log("Synthetic tool URL:", tools.href);
  await Promise.race([once(process, "SIGINT"), once(process, "SIGTERM")]);
  for (const server of servers) { server.closeAllConnections(); server.close(); }
} else try {
  console.log(globalThis.Bun ? "Transport: actual Bun fetch" : "Transport: Node http.request fixture");
  const response = await request("/stream", AbortSignal.timeout(3000));
  const chunks = response[Symbol.asyncIterator]();
  assert.equal(Buffer.from((await chunks.next()).value).toString(), "data: first\n\n");
  assert.equal(await (await fetch(tools)).text(), "direct");
  assert.ok(finish);
  finish();
  assert.equal(Buffer.from((await chunks.next()).value).toString(), "data: second\n\n");
  assert.equal((await chunks.next()).done, true);
  assert.deepEqual({ model, proxy, tool }, { model: 1, proxy: 1, tool: 1 });
  console.log("PASS: model SSE streams through proxy; separate tool request stays direct");

  const controller = new AbortController();
  const aborted = await request("/abort", controller.signal);
  const items = aborted[Symbol.asyncIterator]();
  assert.equal(Buffer.from((await items.next()).value).toString(), "data: first\n\n");
  controller.abort();
  await assert.rejects(items.next());
  for (let i = 0; i < 100 && !cancelled; i++) await sleep(10);
  assert.equal(cancelled, true);
  console.log("PASS: abort closes both client stream and upstream connection");

  const proxyServer = servers[2];
  proxyServer.closeAllConnections();
  await new Promise(resolve => proxyServer.close(resolve));
  await assert.rejects(request("/stream", AbortSignal.timeout(3000)));
  assert.deepEqual({ model, proxy, tool }, { model: 2, proxy: 2, tool: 1 });
  console.log("PASS: proxy outage fails closed; no direct model request");
} finally {
  for (const server of servers) {
    server.closeAllConnections();
    if (server.listening) await new Promise(resolve => server.close(resolve));
  }
}
