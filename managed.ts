import { basename, isAbsolute } from "node:path";
import { randomBytes } from "node:crypto";
import { createConnection } from "node:net";
import { fetchSubscription, readSubscription, readPrivateProfile, subscriptionConfig, type ProxyAuth } from "./subscription";
import { openVpnConfig } from "./openvpn";
import { awgConfig } from "./awg";

type Child = ReturnType<typeof Bun.spawn>;
type State = "stopped" | "checking" | "starting" | "ready" | "stopping";

function probe(port: number): Promise<boolean> {
  return new Promise(resolve => {
    const socket = createConnection({ host: "127.0.0.1", port });
    const done = (ok: boolean) => { socket.destroy(); resolve(ok); };
    socket.once("connect", () => done(true));
    socket.once("error", () => done(false));
    socket.setTimeout(150, () => done(false));
  });
}

// Authentication challenge is a useful readiness check, not an identity proof.
function requiresAuth(port: number): Promise<boolean> {
  return new Promise(resolve => {
    const socket = createConnection({ host: "127.0.0.1", port });
    let head = "";
    const done = (ok: boolean) => { socket.destroy(); resolve(ok); };
    socket.once("connect", () => socket.write("CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n"));
    socket.on("data", chunk => {
      head += chunk.toString();
      if (head.includes("\r\n")) done(/^HTTP\/1\.[01] 407\b/.test(head));
      else if (head.length > 512) done(false);
    });
    socket.once("error", () => done(false));
    socket.once("end", () => done(false));
    socket.setTimeout(300, () => done(false));
  });
}

function waitExit(child: Child, ms: number) {
  return Promise.race([child.exited.then(() => true), Bun.sleep(ms).then(() => false)]);
}

export class ManagedTunnel {
  #state: State = "stopped";
  #epoch = 0;
  #child?: Child;
  #auth?: ProxyAuth;
  #bootstrap?: AbortController;

  constructor(private binary: string, private file: string, private index: number, private port: number, private source: "file" | "url" | "openvpn" | "awg" = "file") {
    if (source === "awg" && !["linux", "darwin"].includes(process.platform)) {
      throw new Error("vpn-for-omp: managed AmneziaWG requires POSIX stdin; use external proxy on Windows");
    }
    const validBinary = source === "awg" ? /^wireproxy$/i : /^sing-box(?:\.exe)?$/i;
    if (!isAbsolute(binary) || !validBinary.test(basename(binary)) ||
        !isAbsolute(file) || !Number.isSafeInteger(index) || index < 1) {
      throw new Error("vpn-for-omp: managed mode needs an absolute trusted backend binary, file and positive index");
    }
  }

  get status() { return this.#state; }

  assertReady() {
    if (this.#state !== "ready" || !this.#auth || !this.#child || this.#child.exitCode !== null) {
      throw new Error("vpn-for-omp: managed proxy is not ready; use /vpn-start");
    }
  }

  proxyOption() {
    this.assertReady();
    const { username, password } = this.#auth!;
    return {
      url: "http://127.0.0.1:" + this.port,
      respectNoProxy: false,
      headers: { "Proxy-Authorization": "Basic " + Buffer.from(username + ":" + password).toString("base64") },
    };
  }

  #spawn(command: "check" | "run", config: string) {
    const env: Record<string, string> = {};
    for (const key of ["PATH", "SystemRoot", "WINDIR", "TEMP", "TMP", "TMPDIR"]) {
      if (process.env[key]) env[key] = process.env[key]!;
    }
    // sing-box uses its native stdin option; POSIX awg-wireproxy accepts
    // /dev/stdin as a config-file path. No generated secret file, argv or logs.
    const args = this.source === "awg" ? [command === "check" ? "-n" : "-s", "-c", "/dev/stdin"] : [command, "-c", "stdin"];
    return Bun.spawn([this.binary, ...args], {
      env, stdin: new Blob([config]), stdout: "ignore", stderr: "ignore",
    });
  }

  async start() {
    if (this.#state !== "stopped") throw new Error("vpn-for-omp: managed proxy already active");
    const epoch = ++this.#epoch;
    this.#state = "checking";
    try {
      const auth = { username: "vpn-for-omp", password: randomBytes(32).toString("base64url") };
      this.#auth = auth;
      const subscription = this.source === "url"
        ? await fetchSubscription(this.file, (this.#bootstrap = new AbortController()).signal)
        : this.source === "openvpn" || this.source === "awg" ? await readPrivateProfile(this.file) : await readSubscription(this.file);
      if (this.#epoch !== epoch) throw new Error();
      this.#bootstrap = undefined;
      const config = this.source === "awg" ? awgConfig(subscription, this.port, auth) : JSON.stringify(this.source === "openvpn"
        ? openVpnConfig(subscription, this.port, auth)
        : subscriptionConfig(subscription, this.index, this.port, auth));
      const check = this.#child = this.#spawn("check", config);
      if (!(await waitExit(check, 5000)) || check.exitCode !== 0 || this.#epoch !== epoch) throw new Error();
      this.#child = undefined;
      if (await probe(this.port) || this.#epoch !== epoch) throw new Error();
      this.#state = "starting";
      const child = this.#child = this.#spawn("run", config);
      for (let attempt = 0; attempt < 50; attempt++) {
        if (this.#epoch !== epoch || child.exitCode !== null) throw new Error();
        if (await requiresAuth(this.port) && child.exitCode === null && this.#epoch === epoch) {
          this.#state = "ready";
          void child.exited.then(() => {
            if (this.#child === child && this.#epoch === epoch) {
              this.#child = undefined;
              this.#auth = undefined;
              this.#state = "stopped";
            }
          });
          return;
        }
        await Bun.sleep(100);
      }
      throw new Error();
    } catch {
      if (this.#epoch === epoch) await this.stop();
      throw new Error("vpn-for-omp: managed proxy could not start; check profile, binary and port");
    }
  }

  async stop() {
    ++this.#epoch;
    this.#state = "stopping"; // Refuse new inference before signaling the child.
    this.#auth = undefined;
    this.#bootstrap?.abort();
    this.#bootstrap = undefined;
    const child = this.#child;
    if (child) {
      if (child.exitCode === null) child.kill();
      if (!(await waitExit(child, 600))) {
        child.kill(9);
        if (!(await waitExit(child, 600))) throw new Error("vpn-for-omp: managed child did not exit");
      }
    }
    this.#child = undefined;
    this.#state = "stopped";
  }
}
