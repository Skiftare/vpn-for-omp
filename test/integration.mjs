import { spawn } from "node:child_process";
import assert from "node:assert/strict";
import { mkdtemp, mkdir } from "node:fs/promises";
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
const fixture = fileURLToPath(new URL("./proof.mjs", import.meta.url));
const extension = fileURLToPath(new URL("./fixture-extension.ts", import.meta.url));
const child = spawn(process.execPath, [fixture, "--serve"], {
  stdio: ["ignore", "pipe", "inherit"],
});
let output = "";
try {
  const [model, proxy] = await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error("fixture startup timeout")), 5000);
    child.stdout.on("data", chunk => {
      output += chunk;
      const model = /VOMP_TEST_MODEL_URL=(\S+)/.exec(output)?.[1];
      const proxy = /VOMP_TEST_PROXY_URL=(\S+)/.exec(output)?.[1];
      if (model && proxy) { clearTimeout(timeout); resolve([model, proxy]); }
    });
    child.on("exit", () => { clearTimeout(timeout); reject(new Error("Fixture failed")); });
  });
  async function run(extraEnv = {}) {
    const result = spawn(bun, [cli, "--cwd", cwd, "--untrusted-project",
      "--offline", "--no-extensions", "--trusted-extension", extension,
      "--model", "vomp-proof/synthetic", "--smol", "vomp-proof/synthetic",
      "--slow", "vomp-proof/synthetic", "--plan", "vomp-proof/synthetic",
      "--no-session", "--max-time", "8s", "--print", "Local test."], {
      cwd, stdio: ["ignore", "pipe", "pipe"],
      env: { HOME: home, PATH: process.env.PATH || "/usr/bin:/bin", TERM: "dumb",
        OMP_VPN_PROVIDER: "vomp-proof", OMP_VPN_ORIGIN: model, OMP_VPN_PROXY: proxy,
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
} finally {
  child.kill("SIGTERM");
}
