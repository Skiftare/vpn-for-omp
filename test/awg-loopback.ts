// Run only in an explicitly isolated, loopback-only Linux network namespace.
import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { spawn, execFileSync, type ChildProcess } from "node:child_process";
import dgram from "node:dgram";
import https from "node:https";
import net from "node:net";
import { once } from "node:events";
import { mkdtemp, mkdir, writeFile, readFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";

const bun = process.env.OMP_TEST_BUN, cli = process.env.OMP_TEST_CLI, awg = process.env.OMP_TEST_AWG;
assert.ok(bun && cli && awg);
assert.equal(process.platform, "linux");
assert.notEqual(process.getuid!(), 0, "fixture must not run as root");
const status = await readFile("/proc/self/status", "utf8");
for (const name of ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"]) {
  assert.match(status, new RegExp(`^${name}:\\s+0+$`, "m"), "all Linux capabilities must be dropped");
}
assert.match(status, /^NoNewPrivs:\s+1$/m);
function assertIsolated() {
  const ip = (...args: string[]) => JSON.parse(execFileSync("/usr/sbin/ip", ["-j", ...args], { encoding: "utf8" }));
  assert.deepEqual(ip("link", "show").map((x: { ifname: string }) => x.ifname), ["lo"]);
  for (const family of ["-4", "-6"]) {
    assert.ok(ip(family, "route", "show", "table", "all").every((x: { dev?: string, dst?: string }) =>
      x.dev === "lo" && x.dst !== "default"));
  }
}
assertIsolated();
const root = await mkdtemp(join(tmpdir(), "omp-awg-loopback-"));
const home = join(root, "home"), cwd = join(root, "empty");
await mkdir(home, { mode: 0o700 }); await mkdir(cwd);
const env = { HOME: home, PATH: process.env.PATH || "/usr/bin:/bin", TERM: "dumb" };
const children: ChildProcess[] = [];
const ompGroups = new Set<number>();
let origin: https.Server | undefined;
const peer = "192.0.2.1", client = "192.0.2.2"; // TEST-NET only, not host addresses
const username = "synthetic", password = randomBytes(32).toString("base64url");
let posts = 0;
function keys() {
  const { privateKey, publicKey } = generateKeyPairSync("x25519");
  return {
    private: privateKey.export({ type: "pkcs8", format: "der" }).subarray(-32).toString("base64"),
    public: publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64"),
  };
}
async function udpPort() {
  const socket = dgram.createSocket("udp4");
  socket.bind(0, "127.0.0.1"); await once(socket, "listening");
  const port = socket.address().port;
  await new Promise<void>(resolve => socket.close(() => resolve()));
  return port;
}
async function tcpPort() {
  const listener = net.createServer(); listener.listen(0, "127.0.0.1"); await once(listener, "listening");
  const port = (listener.address() as net.AddressInfo).port;
  await new Promise<void>(resolve => listener.close(() => resolve()));
  return port;
}
const delay = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));
async function stop(child: ChildProcess) {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const exited = once(child, "exit"); child.kill("SIGTERM");
  if (!(await Promise.race([exited.then(() => true), delay(1000).then(() => false)]))) {
    child.kill("SIGKILL"); await exited;
  }
}
function start(config: string) {
  const proc = spawn(awg!, ["-s", "-c", config], { env, cwd, stdio: "ignore" });
  children.push(proc);
  return proc;
}
function connect(proxy: number, virtualPort: number, credential?: string): Promise<number> {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: "127.0.0.1", port: proxy });
    let head = "";
    socket.setTimeout(1500, () => { socket.destroy(); reject(new Error("CONNECT timeout")); });
    socket.once("error", reject);
    socket.once("connect", () => {
      socket.write(`CONNECT ${peer}:${virtualPort} HTTP/1.1\r\nHost: ${peer}:${virtualPort}\r\n` +
        (credential ? `Proxy-Authorization: Basic ${Buffer.from(credential).toString("base64")}\r\n` : "") + "\r\n");
    });
    socket.on("data", chunk => {
      head += chunk.toString();
      if (head.includes("\r\n")) {
        const match = /^HTTP\/1\.[01] (\d{3})\b/.exec(head);
        socket.destroy(); match ? resolve(Number(match[1])) : reject(new Error("invalid proxy response"));
      } else if (head.length > 1024) { socket.destroy(); reject(new Error("invalid proxy response")); }
    });
    socket.once("end", () => reject(new Error("proxy ended without response")));
  });
}
async function directUnavailable(port: number) {
  const ok = await new Promise<boolean>(resolve => {
    const socket = net.createConnection({ host: peer, port });
    socket.once("connect", () => { socket.destroy(); resolve(true); });
    socket.once("error", () => resolve(false));
    socket.setTimeout(500, () => { socket.destroy(); resolve(false); });
  });
  assert.equal(ok, false, "virtual service must not be reachable via host networking");
}
async function proxyClosed(port: number) {
  for (let i = 0; i < 20; i++) {
    const open = await new Promise<boolean>((resolve, reject) => {
      const socket = net.createConnection({ host: "127.0.0.1", port });
      socket.once("connect", () => { socket.destroy(); resolve(true); });
      socket.once("error", error => (error as NodeJS.ErrnoException).code === "ECONNREFUSED" ? resolve(false) : reject(error));
      socket.setTimeout(300, () => { socket.destroy(); reject(new Error("listener probe timeout")); });
    });
    if (!open) return;
    await delay(50);
  }
  throw new Error("owned managed proxy still listening after OMP shutdown");
}
async function runOmp(port: number, proxy: number, configFile: string, mode: "external" | "managed" | "unstarted" = "external") {
  const extension = fileURLToPath(new URL(mode === "managed" ? "./managed-awg-extension.ts" : "../index.ts", import.meta.url));
  const selected = "vpn-for-omp/synthetic";
  const proc = spawn(bun!, [cli!, "--cwd", cwd, "--untrusted-project", "--offline", "--no-extensions",
    "--trusted-extension", extension, "--model", selected, "--smol", selected, "--slow", selected, "--plan", selected,
    "--no-session", "--max-time", "8s", "--print", "Local tunnel proof."], {
    cwd, detached: true, stdio: ["ignore", "pipe", "pipe"], env: {
      ...env, OMP_VPN_BASE_URL: `https://${peer}:${port}/v1`, OMP_VPN_MODEL: "synthetic",
      OMP_VPN_CONTEXT_WINDOW: "8192", OMP_VPN_MAX_TOKENS: "512", OMP_VPN_API_KEY: "synthetic-only",
      OMP_VPN_PROXY: `http://127.0.0.1:${proxy}`,
      ...(mode === "external" ? { OMP_VPN_PROXY_AUTH_FILE: configFile } : { OMP_VPN_AWG_FILE: configFile, OMP_VPN_AWG_BINARY: awg! }),
      NODE_EXTRA_CA_CERTS: join(root, "ca.pem"), HTTP_PROXY: "http://127.0.0.1:1",
      HTTPS_PROXY: "http://127.0.0.1:1", ALL_PROXY: "http://127.0.0.1:1",
    },
  });
  children.push(proc);
  if (proc.pid) ompGroups.add(proc.pid);
  let output = "";
  proc.stdout!.on("data", chunk => { if (output.length < 65536) output += chunk.toString(); });
  proc.stderr!.resume(); // Never expose even synthetic profile/config diagnostics.
  const timer = setTimeout(() => { if (proc.pid) try { process.kill(-proc.pid, "SIGKILL"); } catch { /* owned group already exited */ } }, 18000);
  try { const [code] = await once(proc, "exit"); return { code, output }; }
  finally { clearTimeout(timer); }
}
try {
  // Ephemeral local TLS CA; only the child OMP process trusts it.
  const openssl = (args: string[]) => execFileSync("/usr/bin/openssl", args, { cwd: root, env, stdio: "ignore" });
  openssl(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=AWG test CA",
    "-keyout", "ca.key", "-out", "ca.pem", "-addext", "basicConstraints=critical,CA:TRUE"]);
  openssl(["req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", `/CN=${peer}`, "-keyout", "server.key", "-out", "server.csr"]);
  await writeFile(join(root, "server.ext"), `subjectAltName=IP:${peer}\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n`);
  openssl(["x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
    "-days", "1", "-out", "server.pem", "-extfile", "server.ext"]);
  origin = https.createServer({ key: await readFile(join(root, "server.key")), cert: await readFile(join(root, "server.pem")) }, (req, res) => {
    assert.equal(req.method, "POST"); assert.equal(req.url, "/v1/chat/completions");
    assert.equal(req.headers.authorization, "Bearer synthetic-only"); assert.equal(req.headers["proxy-authorization"], undefined);
    ++posts; req.resume();
    const frame = (delta: object, finish_reason: string | null) => `data: ${JSON.stringify({ id: "local-awg", object: "chat.completion.chunk", created: 1,
      model: "synthetic", choices: [{ index: 0, delta, finish_reason }] })}\n\n`;
    res.writeHead(200, { "content-type": "text/event-stream" });
    res.end(frame({ role: "assistant", content: "AWG local proof." }, null) + frame({}, "stop") + "data: [DONE]\n\n");
  });
  origin.listen(0, "127.0.0.1"); await once(origin, "listening");
  const originPort = (origin.address() as net.AddressInfo).port;
  const serverUdp = await udpPort(); let clientUdp = await udpPort(); while (clientUdp === serverUdp) clientUdp = await udpPort();
  const proxy = await tcpPort(), virtual = await tcpPort();
  const c = keys(), s = keys();
  // Non-default AWG 2.x parameters exercised by the upstream 3.1 core;
  // no custom crypto/packet serialization in this TypeScript test.
  const awg2 = "Jc = 2\nJmin = 40\nJmax = 80\nS1 = 20\nS2 = 30\nS3 = 10\nS4 = 12\nH1 = 11-20\nH2 = 21-30\nH3 = 31-40\nH4 = 41-50\n";
  const config = (local: string, remote: string, localUdp: number, remoteUdp: number, own: string, other: string) =>
    `[Interface]\nPrivateKey = ${own}\nAddress = ${local}/32\nDNS = ${remote}\nListenPort = ${localUdp}\n${awg2}\n` +
    `[Peer]\nPublicKey = ${other}\nAllowedIPs = ${remote}/32\nEndpoint = 127.0.0.1:${remoteUdp}\n`;
  const serverConfig = join(root, "server.conf"), clientConfig = join(root, "client.conf"), authFile = join(root, "proxy-auth.json");
  // The server-side test relay joins the private netstack to our synthetic TLS origin.
  // No client relay, TunnelDomains, direct fallback, external DNS or OS TUN/route exists.
  await writeFile(serverConfig, config(peer, client, serverUdp, clientUdp, s.private, c.public) +
    `\n[TCPServerTunnel]\nListenPort = ${virtual}\nTarget = 127.0.0.1:${originPort}\n`, { mode: 0o600 });
  await writeFile(clientConfig, config(client, peer, clientUdp, serverUdp, c.private, s.public) +
    `\n[http]\nBindAddress = 127.0.0.1:${proxy}\nUsername = ${username}\nPassword = ${password}\n`, { mode: 0o600 });
  await writeFile(authFile, JSON.stringify({ username, password }), { mode: 0o600 });
  for (const path of [serverConfig, clientConfig]) {
    const result = execFileSync(awg, ["-n", "-c", path], { env, cwd, encoding: "utf8", timeout: 5000, stdio: ["ignore", "pipe", "ignore"] });
    assert.match(result, /Config OK/);
  }
  console.log("PASS pinned source backend config checks, synthetic ephemeral keys");
  await directUnavailable(virtual);
  const server = start(serverConfig), sidecar = start(clientConfig);
  let ready = false;
  for (let i = 0; i < 50; i++) {
    assert.equal(server.exitCode, null, "synthetic AWG server exited before ready");
    assert.equal(sidecar.exitCode, null, "synthetic AWG client exited before ready");
    try { if (await connect(proxy, virtual) === 407) { ready = true; break; } } catch { /* wait for ready */ }
    await delay(100);
  }
  assert.ok(ready, "authenticated loopback listener never became ready");
  assert.equal(await connect(proxy, virtual, "wrong:wrong"), 401);
  assert.equal(posts, 0);
  console.log("PASS missing/wrong Basic auth rejected by actual AWG proxy");
  const success = await runOmp(virtual, proxy, authFile);
  assert.equal(success.code, 0, "actual OMP failed synthetic AWG TLS inference");
  assert.match(success.output, /AWG local proof\./);
  assert.equal(posts, 1);
  assert.ok(!success.output.includes(password));
  await directUnavailable(virtual); assertIsolated();
  console.log("PASS actual stock OMP HTTPS/SSE reaches virtual peer through AWG; no host route and no proxy-auth leak");
  await stop(sidecar); await proxyClosed(proxy);
  // Reuse the same synthetic AWG peer, but let the production plugin own the
  // client process, generated auth and in-memory profile, without ListenPort.
  const privateProfile = join(root, "managed-client.conf");
  await writeFile(privateProfile, config(client, peer, clientUdp, serverUdp, c.private, s.public)
    .replace(`ListenPort = ${clientUdp}\n`, ""), { mode: 0o600 });
  const notStarted = await runOmp(virtual, proxy, privateProfile, "unstarted");
  assert.notEqual(notStarted.code, 0); assert.equal(posts, 1); await proxyClosed(proxy);
  console.log("PASS managed AWG alias cannot infer until its explicit /vpn-start handler runs");
  const managedSuccess = await runOmp(virtual, proxy, privateProfile, "managed");
  assert.equal(managedSuccess.code, 0, "actual OMP managed AWG TLS inference failed");
  assert.match(managedSuccess.output, /AWG local proof\./); assert.equal(posts, 2);
  await proxyClosed(proxy); await directUnavailable(virtual); assertIsolated();
  console.log("PASS actual OMP /vpn-start handler checks/runs backend via POSIX stdin, streams through AWG and stops owned child on shutdown");
  await stop(server);
  const outage = await runOmp(virtual, proxy, privateProfile, "managed");
  assert.notEqual(outage.code, 0); assert.equal(posts, 2);
  await proxyClosed(proxy); await directUnavailable(virtual); assertIsolated();
  console.log("PASS managed peer outage never falls back to direct model endpoint");
} finally {
  // If a timed-out OMP process failed to clean up its child, terminate only
  // the test's own detached process group, never unrelated processes.
  for (const group of ompGroups) try { process.kill(-group, "SIGKILL"); } catch { /* already exited */ }
  for (const child of children.reverse()) await stop(child);
  origin?.closeAllConnections();
  if (origin?.listening) await new Promise<void>(resolve => origin!.close(() => resolve()));
  await rm(root, { recursive: true, force: true });
  assertIsolated();
}
