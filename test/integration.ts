import { spawn } from "node:child_process";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const bun = process.env.OMP_TEST_BUN;
const cli = process.env.OMP_TEST_CLI;
assert.ok(bun && cli, "Provide absolute OMP_TEST_BUN and OMP_TEST_CLI paths");
const root = await mkdtemp(join(tmpdir(), "omp-vpn-proof-"));
const home = join(root, "home");
const cwd = join(root, "empty");
await mkdir(home);
await mkdir(cwd);
const fixture = fileURLToPath(new URL("./proof.ts", import.meta.url));
const extension = fileURLToPath(new URL("../index.ts", import.meta.url));
const child = spawn(process.execPath, [fixture, "--serve"], {
  stdio: ["ignore", "pipe", "inherit"],
  env: { HOME: home, PATH: process.env.PATH || "/usr/bin:/bin" },
});
const alternate = fileURLToPath(new URL("./alternate.ts", import.meta.url));
let output = "";
try {
  const [model, proxy] = await new Promise<[string, string]>((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error("fixture startup timeout")), 5000);
    child.stdout.on("data", chunk => {
      output += chunk;
      const model = /VOMP_TEST_MODEL_URL=(\S+)/.exec(output)?.[1];
      const proxy = /VOMP_TEST_PROXY_URL=(\S+)/.exec(output)?.[1];
      if (model && proxy) { clearTimeout(timeout); resolve([model, proxy]); }
    });
    child.on("exit", () => { clearTimeout(timeout); reject(new Error("Fixture failed")); });
  });
  async function run(extraEnv: Record<string, string> = {}, selector = "vpn-for-omp/synthetic", load: string[] = [extension]) {
    const result = spawn(bun, [cli, "--cwd", cwd, "--untrusted-project",
      "--offline", "--no-extensions", ...load.flatMap(path => ["--trusted-extension", path]),
      "--model", selector, "--smol", selector, "--slow", selector, "--plan", selector,
      "--no-session", "--max-time", "8s", "--print", "Local test."], {
      cwd, stdio: ["ignore", "pipe", "pipe"],
      env: { HOME: home, PATH: process.env.PATH || "/usr/bin:/bin", TERM: "dumb",
        OMP_VPN_BASE_URL: new URL("v1", model).href, OMP_VPN_PROXY: proxy,
        OMP_VPN_MODEL: "synthetic", OMP_VPN_CONTEXT_WINDOW: "8192",
        OMP_VPN_MAX_TOKENS: "512", OMP_VPN_API_KEY: "synthetic-only",
        OMP_VPN_ALT_BASE_URL: new URL("alternate/v1", model).href,
        HTTP_PROXY: "http://127.0.0.1:1", HTTPS_PROXY: "http://127.0.0.1:1",
        ALL_PROXY: "http://127.0.0.1:1", ...extraEnv,
      },
    });
    let stdout = "", stderr = "";
    result.stdout.on("data", x => stdout += x);
    result.stderr.on("data", x => stderr += x);
    const timeout = setTimeout(() => result.kill("SIGKILL"), 15000);
    const code = await new Promise(resolve => result.on("exit", resolve));
    clearTimeout(timeout);
    return { code, stdout, stderr };
  }
  const success = await run();
  assert.equal(success.code, 0, success.stdout + success.stderr + output);
  assert.match(success.stdout, /Local proof\./);
  assert.equal((output.match(/synthetic model request:/g) || []).length, 1);
  assert.doesNotMatch(output, /direct fixture request rejected: POST/);
  console.log("PASS: actual OMP CLI + extension + OpenAI SSE through local proxy");

  for (const key of ["NO_PROXY", "no_proxy"]) {
    const guard = await run({ [key]: "127.0.0.1" });
    assert.notEqual(guard.code, 0);
    assert.match(guard.stdout + guard.stderr, /NO_PROXY is set/);
    assert.equal((output.match(/synthetic model request:/g) || []).length, 1);
    assert.doesNotMatch(output, /direct fixture request rejected: POST/);
    console.log("PASS: actual OMP " + key + " guard rejects before direct inference");
  }

  const down = await run({ OMP_VPN_PROXY: "http://127.0.0.1:1" });
  assert.notEqual(down.code, 0);
  assert.equal((output.match(/synthetic model request:/g) || []).length, 1);
  assert.doesNotMatch(output, /direct fixture request rejected: POST/);
  console.log("PASS: actual OMP proxy outage cannot fall back to direct POST");

  const other = await run({ NO_PROXY: "127.0.0.1" }, "alternate/synthetic", [extension, alternate]);
  assert.equal(other.code, 0, other.stdout + other.stderr + output);
  assert.match(other.stdout, /Alternate direct\./);
  assert.equal((output.match(/synthetic model request:/g) || []).length, 1);
  assert.equal((output.match(/direct alternate model request/g) || []).length, 1);
  console.log("PASS: other provider stays direct despite active alias extension");

  const missing = await run({}, "vpn-for-omp/synthetic", [alternate]);
  assert.notEqual(missing.code, 0);
  assert.match(missing.stdout + missing.stderr, /not found|No model|Unknown model/i);
  assert.equal((output.match(/synthetic model request:/g) || []).length, 1);
  assert.equal((output.match(/direct alternate model request/g) || []).length, 1);
  assert.doesNotMatch(output, /direct fixture request rejected: POST/);
  console.log("PASS: missing alias extension does not select another provider");

  const unconfigured = await run({ OMP_VPN_API_KEY: "" });
  assert.notEqual(unconfigured.code, 0);
  assert.equal((output.match(/synthetic model request:/g) || []).length, 1);
  assert.doesNotMatch(output, /direct fixture request rejected: POST/);
  console.log("PASS: missing alias key reference produces no model request");

  if (process.env.OMP_TEST_SING_BOX) {
    const file = join(root, "synthetic.txt");
    await writeFile(file, "vless://11111111-2222-4333-8444-555555555555@127.0.0.1:1?security=tls&sni=localhost&type=tcp");
    const managed = await run({
      OMP_VPN_SUBSCRIPTION_FILE: file, OMP_VPN_SUBSCRIPTION_INDEX: "1",
      OMP_VPN_SING_BOX: process.env.OMP_TEST_SING_BOX,
    });
    assert.notEqual(managed.code, 0);
    assert.match(managed.stdout + managed.stderr, /managed proxy is not ready/);
    assert.equal((output.match(/synthetic model request:/g) || []).length, 1);
    assert.doesNotMatch(output, /direct fixture request rejected: POST/);
    console.log("PASS: actual OMP managed alias refuses inference before explicit start");
    const shorthand = await run({
      OMP_VPN_SUBSCRIPTION_FILE: file, OMP_VPN_SUBSCRIPTION_INDEX: "1",
      OMP_VPN_SING_BOX: process.env.OMP_TEST_SING_BOX,
      OMP_VPN_PROXY: proxy.replace("127.0.0.1", "127.1"),
    });
    assert.notEqual(shorthand.code, 0);
    assert.equal((output.match(/synthetic model request:/g) || []).length, 1);
    assert.doesNotMatch(output, /direct fixture request rejected: POST/);
    console.log("PASS: managed mode rejects non-literal loopback host");

    const urlFile = join(root, "subscription-url.txt");
    await writeFile(urlFile, "https://127.0.0.1:1/?token=synthetic-only", {mode:0o600});
    const urlMode = await run({
      OMP_VPN_SUBSCRIPTION_URL_FILE: urlFile, OMP_VPN_SUBSCRIPTION_INDEX: "1",
      OMP_VPN_SING_BOX: process.env.OMP_TEST_SING_BOX,
    });
    assert.notEqual(urlMode.code, 0);
    assert.match(urlMode.stdout + urlMode.stderr, /managed proxy is not ready/);
    const both = await run({
      OMP_VPN_SUBSCRIPTION_FILE: file, OMP_VPN_SUBSCRIPTION_URL_FILE: urlFile,
      OMP_VPN_SUBSCRIPTION_INDEX: "1", OMP_VPN_SING_BOX: process.env.OMP_TEST_SING_BOX,
    });
    assert.notEqual(both.code, 0);
    assert.equal((output.match(/synthetic model request:/g) || []).length, 1);
    assert.doesNotMatch(output, /direct fixture request rejected: POST/);
    console.log("PASS: URL-configured alias waits for explicit start, and two sources are rejected");

    const ovpnFile=join(root,"profile.ovpn");
    await writeFile(ovpnFile,"synthetic-not-read-before-start",{mode:0o600});
    const openVpn = await run({
      OMP_VPN_OPENVPN_FILE: ovpnFile, OMP_VPN_SING_BOX: process.env.OMP_TEST_SING_BOX,
    });
    assert.notEqual(openVpn.code,0);
    assert.match(openVpn.stdout+openVpn.stderr,/managed proxy is not ready/);
    const openVpnIndex = await run({
      OMP_VPN_OPENVPN_FILE: ovpnFile, OMP_VPN_SING_BOX: process.env.OMP_TEST_SING_BOX,
      OMP_VPN_SUBSCRIPTION_INDEX: "1",
    });
    assert.notEqual(openVpnIndex.code,0);
    const openVpnConflict = await run({
      OMP_VPN_OPENVPN_FILE: ovpnFile, OMP_VPN_SING_BOX: process.env.OMP_TEST_SING_BOX,
      OMP_VPN_SUBSCRIPTION_URL_FILE:urlFile,
    });
    assert.notEqual(openVpnConflict.code,0);
    assert.equal((output.match(/synthetic model request:/g) || []).length, 1);
    assert.doesNotMatch(output, /direct fixture request rejected: POST/);
    console.log("PASS: OpenVPN mode waits for explicit start, rejects subscription index and conflicting source");

  }
  if (["linux", "darwin"].includes(process.platform)) {
    const awgFile = join(root, "profile.conf"), awgBinary = join(root, "wireproxy");
    const awgEnv = { OMP_VPN_AWG_FILE: awgFile, OMP_VPN_AWG_BINARY: awgBinary,
      OMP_VPN_BASE_URL: new URL("v1", model).href.replace(/^http:/, "https:") };
    await writeFile(awgFile, "synthetic-not-read-before-start", { mode: 0o600 });
    const stopped = await run(awgEnv);
    assert.notEqual(stopped.code, 0);
    assert.match(stopped.stdout + stopped.stderr, /managed proxy is not ready/);
    for (const extra of [{ OMP_VPN_SUBSCRIPTION_INDEX: "1" }, { OMP_VPN_SING_BOX: join(root, "sing-box") },
      { OMP_VPN_OPENVPN_FILE: awgFile }, { OMP_VPN_PROXY_AUTH_FILE: awgFile }, { OMP_VPN_AWG_BINARY: "" }]) {
      const conflict = await run({ ...awgEnv, ...extra });
      assert.notEqual(conflict.code, 0);
    }
    assert.equal((output.match(/synthetic model request:/g) || []).length, 1);
    assert.doesNotMatch(output, /direct fixture request rejected: POST/);
    console.log("PASS: managed AmneziaWG alias waits for explicit start, rejects other source/backend/auth modes");
  }

} finally {
  child.kill("SIGTERM");
  await rm(root, { recursive: true, force: true });
}
