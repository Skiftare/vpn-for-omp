import { test, expect } from "bun:test";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:net";
import { once } from "node:events";
import { awgConfig } from "../awg";
import { ManagedTunnel } from "../managed";

const synthetic = (n: number) => Buffer.alloc(32, n).toString("base64");
const auth = { username: "local-test", password: "synthetic-only" };
const profile = `[Interface]\nPrivateKey = ${synthetic(1)}\nAddress = 192.0.2.2/32\nDNS = 192.0.2.1\nMTU = 1280\nJc = 2\nJmin = 40\nJmax = 80\nS1 = 20\nS2 = 30\nS3 = 12\nS4 = 14\nH1 = 11-20\nH2 = 21-30\nH3 = 31-40\nH4 = 41-50\nI1 = <b 0x0102><r 10><t>\nI2 = \n\n[Peer]\nPublicKey = ${synthetic(2)}\nPresharedKey = ${synthetic(3)}\nEndpoint = 127.0.0.1:51820\nAllowedIPs = 192.0.2.1/32\nPersistentKeepalive = 25\n`;
const profile31 = profile.replace("S2 = 30", "S2 = 20").replace("S3 = 12", "S3 = 20").replace("S4 = 14", "S4 = 20")
  .replace("H1 = 11-20\nH2 = 21-30\nH3 = 31-40\nH4 = 41-50", "H1 = 1\nH2 = 2\nH3 = 3\nH4 = 4")
  .replace("\n[Peer]", `\nHeaderProtectionKey = ${synthetic(4)}\nContentPaddingAddition = 1-3\nRekeyAfterTime = 120-140\nRekeyTimeout = 5-7\nRejectAfterTime = 180-200\nKeepaliveTimeout = 10-12\nMaxHandshakeAttempts = 15-17\nRandomTrailers = on\nDisableCookies = off\n\n[Peer]`);

test("single-peer AWG subset preserves backend fields and adds only private loopback HTTP", () => {
  const generated = awgConfig(profile, 38271, auth);
  expect(generated).toContain("I1 = <b 0x0102><r 10><t>");
  expect(generated).toContain("I2 = \n");
  expect(generated).toContain("H4 = 41-50");
  expect(generated).toContain("S3 = 12\nS4 = 14");
  expect(generated).toContain("\n[http]\nBindAddress = 127.0.0.1:38271\nUsername = local-test\nPassword = synthetic-only\n");
  expect(generated).not.toContain("TunnelDomains");
  expect(generated).not.toContain("ListenPort");
  const newer = awgConfig(profile31, 38271, auth);
  for (const field of ["HeaderProtectionKey", "ContentPaddingAddition = 1-3", "RekeyAfterTime = 120-140", "RekeyTimeout = 5-7",
    "RejectAfterTime = 180-200", "KeepaliveTimeout = 10-12", "MaxHandshakeAttempts = 15-17", "RandomTrailers = true", "DisableCookies = false"]) {
    expect(newer).toContain(field);
  }
  expect(awgConfig(profile.replace("127.0.0.1:51820", "[::1]:51820"), 38271, auth)).toContain("Endpoint = [::1]:51820");
});

test("AWG profile rejects section/option injection, unsupported fields and ambiguous data", () => {
  for (const bad of [
    profile+"\n[http]\nBindAddress=0.0.0.0:8080\n", profile+"\n[Socks5]\n", profile+"\n[Peer]\n", "vpn://fixture-secret",
    "WGConfig=/path/file\n"+profile,
    ...["PreUp", "PostUp", "PreDown", "PostDown", "Table", "SaveConfig", "ListenPort", "TunnelDomains", "LogDomains", "CheckAlive", "Unknown"].map(k=>profile.replace("MTU = 1280",k+" = bad")),
    profile.replace("DNS = 192.0.2.1", "DNS = "), profile.replace("DNS = 192.0.2.1", "DNS = $SECRET"),
    profile.replace("DNS = 192.0.2.1", "DNS = 192.0.2.1\nDns = 192.0.2.2"), profile.replace("DNS = 192.0.2.1", "DNS = 192.0.2.1 ; bad"),
    profile.replace("DNS = 192.0.2.1", ""), profile.replace("PrivateKey = "+synthetic(1), "PrivateKey = fixture-secret"),
    profile.replace("Endpoint = 127.0.0.1:51820", "Endpoint = http://127.0.0.1:51820"),
    profile.replace("AllowedIPs = 192.0.2.1/32", "AllowedIPs = "),
    profile.replace("Address = 192.0.2.2/32", "Address = 192.0.2.2/24"),
    profile.replace("I1 = <b 0x0102><r 10><t>", "I1 = <r 9999>"),
    profile.replace("I1 = <b 0x0102><r 10><t>", "I1 = <b 0x01>\n[Resolve]"),
    profile.replace("Jc = 2", "Jc = 02"), profile.replace("H1 = 11-20", "H1 = 20-11"),
    profile.replace("Jmin = 40\n", ""), profile.replace("Jmax = 80\n", ""),
    profile.replace("Jmin = 40\nJmax = 80\n", ""), profile.replace("Jmin = 40", "Jmin = 81"),
    profile.replace("Jmax = 80", "Jmax = 1281"), profile.replace("Jc = 2", "Jc = 129"), profile.replace("Jc = 2", "Jc = 0"),
  ]) expect(() => awgConfig(bad, 38271, auth)).toThrow("unsupported or invalid AmneziaWG profile");
  expect(() => awgConfig(profile, 38271, { username: auth.username, password: "bad\n[http]" })).toThrow();
});

const binary = process.env.OMP_TEST_AWG;
test.skipIf(!binary || !["linux", "darwin"].includes(process.platform))("real pinned AWG configtest through POSIX stdin, including 3.x parameters", async () => {
  for (const text of [profile, profile31]) {
    const child = Bun.spawn([binary!, "-n", "-c", "/dev/stdin"], {
      env: { PATH: process.env.PATH || "/usr/bin:/bin" }, stdin: new Blob([awgConfig(text, 38271, auth)]), stdout: "pipe", stderr: "ignore",
    });
    const result = await new Response(child.stdout).text();
    expect(await child.exited).toBe(0); expect(result).toContain("Config OK");
  }
}, 10000);

test.skipIf(!["linux", "darwin"].includes(process.platform))("synthetic AWG child uses stdin, no inherited model key and owned authenticated lifecycle", async () => {
  const dir = await mkdtemp(join(tmpdir(), "vomp-awg-unit-"));
  const fake = join(dir, "wireproxy"), file = join(dir, "profile.conf");
  const held = createServer(); held.listen(0, "127.0.0.1"); await once(held, "listening");
  const port = (held.address() as { port: number }).port;
  const previous = process.env.OMP_VPN_API_KEY;
  process.env.OMP_VPN_API_KEY = "must-not-inherit";
  const tunnel = new ManagedTunnel(fake, file, 1, port, "awg");
  try {
    await writeFile(file, profile, { mode: 0o600 });
    await writeFile(fake, `#!${process.execPath}\nimport assert from "node:assert/strict";\nimport { readFileSync } from "node:fs";\nimport http from "node:http";\nassert.deepEqual(process.argv.slice(3), ["-c", "/dev/stdin"]);\nassert.equal(process.env.OMP_VPN_API_KEY, undefined);\nconst config = readFileSync(0,"utf8");\nassert.ok(config.includes("[http]\\nBindAddress = 127.0.0.1:${port}\\nUsername = vpn-for-omp\\n"));\nassert.ok(!config.includes("TunnelDomains"));\nassert.ok(!config.includes("ListenPort"));\nassert.ok(/Password = [A-Za-z0-9_-]{43}/.test(config));\nif (process.argv[2] === "-n") process.exit(0);\nassert.equal(process.argv[2],"-s");\nconst server = http.createServer((_req,res)=>res.writeHead(407).end());\nserver.on("connect",(_req,socket)=>socket.end("HTTP/1.1 407 Proxy Authentication Required\\r\\n\\r\\n"));\nserver.listen(${port}, "127.0.0.1");\n`, { mode: 0o700 });
    await expect(tunnel.start()).rejects.toThrow("could not start");
    expect(held.listening).toBe(true);
    await new Promise<void>(resolve => held.close(() => resolve()));
    await tunnel.start(); expect(tunnel.status).toBe("ready");
    const first = tunnel.proxyOption().headers["Proxy-Authorization"];
    await tunnel.stop(); expect(() => tunnel.proxyOption()).toThrow("not ready");
    await tunnel.start(); expect(tunnel.proxyOption().headers["Proxy-Authorization"]).not.toBe(first);
    await tunnel.stop(); expect(tunnel.status).toBe("stopped");
  } finally {
    if (previous === undefined) delete process.env.OMP_VPN_API_KEY; else process.env.OMP_VPN_API_KEY = previous;
    if (held.listening) await new Promise<void>(resolve => held.close(() => resolve()));
    await tunnel.stop(); await rm(dir, { recursive: true, force: true });
  }
}, 15000);
