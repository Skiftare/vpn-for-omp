import { spawn, execFileSync } from "node:child_process";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, rm, writeFile, copyFile } from "node:fs/promises";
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
  async function run(extraEnv: Record<string, string> = {}, selector = "vpn-for-omp/synthetic", load: string[] | null = [extension], homeDir = home) {
    const result = spawn(bun, [cli, "--cwd", cwd, "--untrusted-project",
      "--offline", ...(load === null ? [] : ["--no-extensions", ...load.flatMap(path => ["--trusted-extension", path])]),
      "--model", selector, "--smol", selector, "--slow", selector, "--plan", selector,
      "--no-session", "--max-time", "8s", "--print", "Local test."], {
      cwd, stdio: ["ignore", "pipe", "pipe"],
      env: { HOME: homeDir, PATH: process.env.PATH || "/usr/bin:/bin", TERM: "dumb",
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

  // Ordinary user-level package install, not an injected extension path. The
  // temporary checkout is outside the stock OMP installation's node_modules.
  const installHome = join(root, "installed-home"), checkout = join(root, "checkout");
  await mkdir(installHome); await mkdir(checkout);
  for (const name of ["package.json", "index.ts", "managed.ts", "subscription.ts", "openvpn.ts", "awg.ts"]) {
    await copyFile(fileURLToPath(new URL("../" + name, import.meta.url)), join(checkout, name));
  }
  const installEnv = { HOME: installHome, PATH: process.env.PATH || "/usr/bin:/bin", TERM: "dumb",
    HTTP_PROXY: "http://127.0.0.1:1", HTTPS_PROXY: "http://127.0.0.1:1", ALL_PROXY: "http://127.0.0.1:1" };
  const plugin = (...args: string[]) => execFileSync(bun, [cli, "plugin", ...args], {cwd, env: installEnv, encoding: "utf8", timeout: 10000});
  const installed = JSON.parse(plugin("install", checkout, "--json"));
  assert.equal(installed.name, "vpn-for-omp"); assert.equal(installed.enabled, true);
  assert.deepEqual(installed.manifest.extensions, ["./index.ts"]);
  const listing = () => JSON.parse(plugin("list", "--json")).npm as Array<{name: string, enabled: boolean}>;
  assert.equal(listing().find(x => x.name === "vpn-for-omp")?.enabled, true);
  const before = (output.match(/synthetic model request:/g) || []).length;
  const ordinary = await run({}, "vpn-for-omp/synthetic", null, installHome);
  assert.equal(ordinary.code, 0, ordinary.stdout + ordinary.stderr);
  assert.match(ordinary.stdout, /Local proof\./);
  assert.equal((output.match(/synthetic model request:/g) || []).length, before + 1);
  assert.doesNotMatch(output, /direct fixture request rejected: POST/);
  console.log("PASS installed user-level plugin automatically loads and routes a real stock OMP SSE request");

  // Inspect the installed plugin's real RPC command registry. Deliberately
  // absent backend: /vpn-start handles the command locally and fails closed;
  // native backend lifecycle/handshake are covered by separate loopback labs.
  const managedFile = join(root, "managed-install.txt");
  await writeFile(managedFile, "vless://11111111-2222-4333-8444-555555555555@127.0.0.1:1?security=tls&sni=localhost&type=tcp", {mode:0o600});
  const rpc = spawn(bun, [cli, "--cwd", cwd, "--untrusted-project", "--offline", "--no-session", "--mode", "rpc",
    "--model", "vpn-for-omp/synthetic", "--smol", "vpn-for-omp/synthetic", "--slow", "vpn-for-omp/synthetic", "--plan", "vpn-for-omp/synthetic"], {
    cwd, stdio: ["pipe", "pipe", "pipe"], env: {...installEnv,
      OMP_VPN_BASE_URL: new URL("v1", model).href, OMP_VPN_PROXY: proxy, OMP_VPN_MODEL:"synthetic",
      OMP_VPN_CONTEXT_WINDOW:"8192", OMP_VPN_MAX_TOKENS:"512", OMP_VPN_API_KEY:"synthetic-only",
      OMP_VPN_SUBSCRIPTION_FILE:managedFile, OMP_VPN_SUBSCRIPTION_INDEX:"1", OMP_VPN_SING_BOX:join(root,"sing-box")},
  });
  // The documented RPC protocol replies as NDJSON; wait for the real local
  // slash-command result rather than treating echoed prompt text as proof.
  const received = new Map<string, any>();
  rpc.stderr!.resume();
  try {
    await new Promise<void>((resolve, reject) => {
      let pending = "";
      const timer = setTimeout(() => reject(new Error("installed plugin RPC timeout")), 12000);
      rpc.once("error", error => {clearTimeout(timer);reject(error);});
      rpc.once("exit", code => {clearTimeout(timer); if(received.size<4) reject(new Error("installed RPC exited: " + code));});
      rpc.stdout!.on("data", chunk => {
        pending += chunk.toString(); let i: number;
        while ((i = pending.indexOf("\n")) >= 0) {
          const line = pending.slice(0,i); pending=pending.slice(i+1);
          let msg; try {msg=JSON.parse(line);} catch {continue;}
          if (msg.type==="response" && ["commands","state"].includes(msg.id)) received.set(msg.id,msg);
          if (msg.type==="prompt_result" && ["status","start"].includes(msg.id)) received.set(msg.id,msg);
        }
        if (received.size===4) {clearTimeout(timer);resolve();}
      });
      for (const command of [{type:"get_available_commands",id:"commands"},{type:"get_state",id:"state"},
        {type:"prompt",id:"status",message:"/vpn-status"},{type:"prompt",id:"start",message:"/vpn-start"}]) rpc.stdin!.write(JSON.stringify(command)+"\n");
    });
    assert.equal(received.get("commands").success,true);
    const names=received.get("commands").data.commands.map((x:{name:string})=>x.name);
    for (const name of ["vpn-status","vpn-start","vpn-stop"]) assert.ok(names.includes(name),"missing installed command: "+name);
    assert.equal(received.get("state").data.model.provider,"vpn-for-omp");
    for (const id of ["status","start"]) {
      assert.equal(received.get(id).agentInvoked,false);assert.equal(received.get(id).status,"completed");
    }
  } finally {
    if(rpc.exitCode===null && rpc.signalCode===null) {
      const exited = new Promise<void>(resolve=>rpc.once("exit",()=>resolve()));
      rpc.stdin!.end();
      const timeout = setTimeout(()=>rpc.kill("SIGKILL"),1000);
      await exited; clearTimeout(timeout);
    }
  }
  assert.equal((output.match(/synthetic model request:/g) || []).length, before + 1);
  console.log("PASS installed managed model and /vpn-start, /vpn-stop, /vpn-status are registered; local command invocation never calls model");
  plugin("disable", "vpn-for-omp");
  assert.equal(listing().find(x => x.name === "vpn-for-omp")?.enabled, false);
  const disabled = await run({}, "vpn-for-omp/synthetic", null, installHome);
  assert.notEqual(disabled.code,0); assert.match(disabled.stdout+disabled.stderr,/not found|No model|Unknown model/i);
  assert.equal((output.match(/synthetic model request:/g) || []).length, before + 1);
  plugin("uninstall", "vpn-for-omp");
  assert.ok(!listing().some(x => x.name === "vpn-for-omp"));
  console.log("PASS normal plugin disable/uninstall removes the alias without direct inference");

} finally {
  child.kill("SIGTERM");
  await rm(root, { recursive: true, force: true });
}
