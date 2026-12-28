import { test, expect } from "bun:test";
import { mkdtemp, writeFile, rm, symlink, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:net";
import { once } from "node:events";
import { createServer as createHttpsServer } from "node:https";
import { execFileSync } from "node:child_process";
import { subscriptionConfig as configWithAuth, readSubscription } from "../subscription";
import { ManagedTunnel } from "../managed";

const id = "11111111-2222-4333-8444-555555555555";
const vless = `vless://${id}@127.0.0.1:1?security=tls&sni=localhost&type=tcp&encryption=none`;
const reality = `vless://${id}@127.0.0.1:1?security=reality&sni=localhost&type=tcp&encryption=none&fp=chrome&pbk=${Buffer.alloc(32, 7).toString("base64url")}&sid=0011223344556677&flow=xtls-rprx-vision`;
const vmess = "vmess://" + Buffer.from(JSON.stringify({
  v: "2", add: "127.0.0.1", port: "1", id, aid: "0", scy: "auto",
  net: "ws", type: "none", host: "localhost", path: "/", tls: "tls",
  sni: "localhost",
})).toString("base64");
const hy2 = "hy2://fixture%3Aonly@127.0.0.1:1/?sni=localhost&obfs=salamander&obfs-password=synthetic-only";
const entries = [vless, vmess, hy2, reality];
const fixtureAuth = { username: "fixture-local", password: "dummy-only" };
const subscriptionConfig = (text: string, index: number, port: number) =>
  configWithAuth(text, index, port, fixtureAuth);

test("plaintext/base64 subscriptions select exactly one outbound", () => {
  for (const encoded of [entries.join("\n"), Buffer.from(entries.join("\n")).toString("base64")]) {
    expect(subscriptionConfig(encoded, 1, 38271).outbounds[0].type).toBe("vless");
    expect(subscriptionConfig(encoded, 2, 38271).outbounds[0].type).toBe("vmess");
    expect(subscriptionConfig(encoded, 3, 38271).outbounds[0].type).toBe("hysteria2");
    expect(subscriptionConfig(encoded, 4, 38271).outbounds[0].type).toBe("vless");
    const config = subscriptionConfig(encoded, 2, 38271);
    expect(config.outbounds).toHaveLength(1);
    expect(config.route.final).toBe("vpn");
    expect(config.inbounds).toEqual([{type:"http",tag:"llm-in",listen:"127.0.0.1",listen_port:38271, users:[fixtureAuth],set_system_proxy:false}]);
    expect(JSON.stringify(config)).not.toContain('"type":"direct"');
    expect(JSON.stringify(config)).not.toContain('"type":"tun"');
    expect(JSON.stringify(config)).not.toContain('"insecure":true');
  }
});

test("reject unknown, insecure, malformed and unselected input without leaking credentials", () => {
  for (const bad of [vless.replace("security=tls", "security=none"), vless+"&allowInsecure=1",
    hy2+"&insecure=1", hy2+"&pinSHA256=abc123", vless+"&unexpected=true",
    "vmess://%%notbase64", "vpn://fixture-secret", "https://subscription.invalid/token-secret",
    vless.replace("type=tcp", "type=xhttp")]) {
    expect(() => subscriptionConfig(bad, 1, 38271)).toThrow("unsupported or invalid subscription entry");
  }
  expect(() => subscriptionConfig(vless, 2, 38271)).toThrow("unsupported or invalid subscription entry");
  const malformedVmess = "vmess://" + Buffer.from(JSON.stringify({
    v:"2", add:"127.0.0.1", port:1, id, tls:"tls", insecure:{ nested:"secret" },
  })).toString("base64");
  expect(() => subscriptionConfig(malformedVmess, 1, 38271)).toThrow("unsupported or invalid subscription entry");
  expect(() => configWithAuth(vless, 1, 38271, { username:"", password:"" })).toThrow("unsupported or invalid subscription entry");
});

test("local file reader rejects oversized and non-regular input", async () => {
  const temp = await mkdtemp(join(tmpdir(), "vomp-file-test-"));
  try {
    const file = join(temp, "profile.txt");
    await writeFile(file, vless, { mode: 0o600 });
    expect(await readSubscription(file)).toBe(vless);
    await expect(readSubscription(temp)).rejects.toThrow("unsupported or invalid subscription entry");
    if (process.platform !== "win32") {
      const link = join(temp, "link.txt");
      await symlink(file, link);
      await expect(readSubscription(link)).rejects.toThrow("unsupported or invalid subscription entry");
    }
    await writeFile(file, Buffer.alloc(1024 * 1024 + 1));
    await expect(readSubscription(file)).rejects.toThrow("unsupported or invalid subscription entry");
  } finally { await rm(temp, { recursive: true, force: true }); }
});

const binary = process.env.OMP_TEST_SING_BOX;
test.skipIf(!binary)("real sing-box checks all four synthetic configs through stdin", async () => {
  for (const entry of entries) {
    const child = Bun.spawn([binary!, "check", "-c", "stdin"], {
      stdin: new Blob([JSON.stringify(subscriptionConfig(entry, 1, 38271))]),
      stdout: "ignore", stderr: "pipe",
    });
    const output = await new Response(child.stderr).text();
    expect(await child.exited, output).toBe(0);
  }
}, 15000);

async function lifecycle(path: string, verify?: (tunnel: ManagedTunnel) => Promise<void>) {
  const temp = await mkdtemp(join(tmpdir(), "vomp-managed-test-"));
  const file = join(temp, "fixture.txt");
  await writeFile(file, vless, { mode: 0o600 });
  const held = createServer();
  held.listen(0, "127.0.0.1");
  await once(held, "listening");
  const listenPort = (held.address() as { port: number }).port;
  const tunnel = new ManagedTunnel(path, file, 1, listenPort);
  try {
    expect(() => tunnel.assertReady()).toThrow("not ready");
    await expect(tunnel.start()).rejects.toThrow("could not start");
    expect(held.listening).toBe(true);
    await new Promise<void>(resolve => held.close(() => resolve()));
    await tunnel.start();
    expect(tunnel.status).toBe("ready");
    expect(() => tunnel.assertReady()).not.toThrow();
    if (verify) await verify(tunnel);
    const first = tunnel.proxyOption().headers["Proxy-Authorization"];
    await tunnel.stop();
    expect(() => tunnel.proxyOption()).toThrow("not ready");
    await tunnel.start();
    expect(tunnel.proxyOption().headers["Proxy-Authorization"]).not.toBe(first);
    await tunnel.stop();
    expect(tunnel.status).toBe("stopped");
    expect(() => tunnel.assertReady()).toThrow("not ready");
    held.listen(listenPort, "127.0.0.1");
    await once(held, "listening");
    expect(held.listening).toBe(true);
  } finally {
    if (held.listening) await new Promise<void>(resolve => held.close(() => resolve()));
    await tunnel.stop();
    await rm(temp, { recursive: true, force: true });
  }
}

test.skipIf(process.platform === "win32")("synthetic authenticated CONNECT child: real Bun header, 407, private origin, stdin and owned lifecycle", async () => {
  const temp = await mkdtemp(join(tmpdir(), "vomp-standin-"));
  const fake = join(temp, "sing-box");
  const events = join(temp, "proxy-events.txt");
  const before = process.env.OMP_VPN_API_KEY;
  process.env.OMP_VPN_API_KEY = "dummy-do-not-inherit";
  try {
    await writeFile(fake, `#!/usr/bin/env node
const net = require("node:net");
const http = require("node:http");
const fs = require("node:fs");
const events = ${JSON.stringify(events)};
const assert = require("node:assert/strict");
assert.deepEqual(process.argv.slice(3), ["-c", "stdin"]);
assert.equal(process.env.OMP_VPN_API_KEY, undefined);
const cfg = JSON.parse(fs.readFileSync(0, "utf8"));
assert.equal(cfg.inbounds[0].listen, "127.0.0.1");
assert.equal(cfg.outbounds.length, 1);
assert.equal(cfg.route.final, "vpn");
if (process.argv[2] === "check") process.exit(0);
assert.equal(process.argv[2], "run");
const users = cfg.inbounds[0].users;
assert.equal(users.length, 1);
assert.ok(users[0].password.length >= 32);
assert.equal(cfg.inbounds[0].set_system_proxy, false);
const expected = "Basic " + Buffer.from(users[0].username + ":" + users[0].password).toString("base64");
const server = http.createServer((_req,res) => res.writeHead(407).end());
server.on("clientError", (_error, socket) => socket.destroy());
server.on("connect", (req, socket, head) => {
  socket.on("error", () => socket.destroy());
  if (req.headers["proxy-authorization"] !== expected) {
    fs.appendFileSync(events, "denied\\n", {mode:0o600});
    socket.end("HTTP/1.1 407 Proxy Authentication Required\\r\\nProxy-Authenticate: Basic realm=fixture\\r\\nContent-Length: 0\\r\\nConnection: close\\r\\n\\r\\n");
    return;
  }
  fs.appendFileSync(events, "accepted\\n", {mode:0o600});
  const match = /^127\\.0\\.0\\.1:(\\d+)$/.exec(req.url);
  if (!match) { socket.end("HTTP/1.1 403 Forbidden\\r\\n\\r\\n"); return; }
  const upstream = net.connect(Number(match[1]), "127.0.0.1");
  upstream.once("connect", () => {
    socket.write("HTTP/1.1 200 Connection Established\\r\\n\\r\\n");
    if (head.length) upstream.write(head);
    socket.pipe(upstream); upstream.pipe(socket);
  });
  socket.on("error", () => upstream.destroy()); upstream.on("error", () => socket.destroy());
  socket.on("close", () => upstream.destroy()); upstream.on("close", () => socket.destroy());
});
server.listen(cfg.inbounds[0].listen_port, "127.0.0.1");
process.on("SIGTERM", () => server.close(() => process.exit(0)));
`, { mode: 0o700 });
    // Local CA and leaf; TLS stays enabled, and proxy credentials must not reach origin.
    const openssl = (args: string[]) => execFileSync("openssl", args, { cwd:temp, stdio:"ignore" });
    openssl(["req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=proxy-auth-test-ca","-keyout","ca.key","-out","ca.pem","-addext","basicConstraints=critical,CA:TRUE"]);
    openssl(["req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=127.0.0.1","-keyout","server.key","-out","server.csr"]);
    await writeFile(join(temp,"server.ext"),"subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n");
    openssl(["x509","-req","-in","server.csr","-CA","ca.pem","-CAkey","ca.key","-CAcreateserial","-days","1","-out","server.pem","-extfile","server.ext"]);
    const ca = await readFile(join(temp,"ca.pem"), "utf8");
    let requests = 0;
    const origin = createHttpsServer({
      key: await readFile(join(temp,"server.key")), cert: await readFile(join(temp,"server.pem")),
    }, (req,res) => {
      expect(req.headers["proxy-authorization"]).toBeUndefined();
      requests++;
      res.setHeader("Connection", "close");
      res.end("auth proof");
    });
    origin.listen(0,"127.0.0.1");
    await once(origin,"listening");
    const originPort = (origin.address() as {port: number}).port;
    const url = "https://127.0.0.1:" + originPort;
    try {
      await lifecycle(fake, async tunnel => {
        const proxy = tunnel.proxyOption();
        // Fresh Bun processes avoid pooled CONNECT tunnels in the negative tests.
        // Auth and CA are only sent through the child's stdin, never argv/env.
        const call = async (option: typeof proxy | Omit<typeof proxy, "headers"> & { headers: Record<string, string> }) => {
          const child = Bun.spawn([process.execPath, "-e", `
            const input = JSON.parse(await Bun.stdin.text());
            try {
              const res = await fetch(input.url, { proxy: input.proxy, tls: { ca: input.ca }, signal: AbortSignal.timeout(2000) });
              if (!res.ok) process.exit(2);
              console.log(await res.text());
            } catch { process.exit(1); }
          `], {
            env: { PATH: process.env.PATH || "/usr/bin:/bin", NO_PROXY: "127.0.0.1" },
            stdin: new Blob([JSON.stringify({ url, ca, proxy: option })]),
            stdout: "pipe", stderr: "ignore",
          });
          const output = await new Response(child.stdout).text();
          return { output, code: await child.exited };
        };
        const success = await call(proxy);
        expect(success.code).toBe(0);
        expect(success.output.trim()).toBe("auth proof");
        expect(requests).toBe(1);
        expect(await readFile(events, "utf8")).toContain("accepted");
        for (const headers of [{}, {"Proxy-Authorization":"Basic ZmFrZTpmYWtl"}]) {
          const count = (await readFile(events, "utf8")).match(/^denied$/gm)?.length ?? 0;
          expect((await call({ ...proxy, headers })).code).not.toBe(0);
          const after = (await readFile(events, "utf8")).match(/^denied$/gm)?.length ?? 0;
          expect(after).toBeGreaterThan(count); // Server actually emitted HTTP 407.
          expect(tunnel.status).toBe("ready");
        }
        expect(requests).toBe(1);
      });
    } finally {
      origin.closeAllConnections();
      await new Promise<void>(resolve => origin.close(() => resolve()));
    }
  } finally {
    if (before === undefined) delete process.env.OMP_VPN_API_KEY;
    else process.env.OMP_VPN_API_KEY = before;
    await rm(temp, { recursive: true, force: true });
  }
}, 20000);

test.skipIf(!binary || process.env.OMP_TEST_SING_BOX_RUN !== "1")(
  "optional real sing-box listener lifecycle (no outbound handshake)",
  async () => lifecycle(binary!), 20000,
);
