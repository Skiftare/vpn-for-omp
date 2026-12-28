import { test, expect } from "bun:test";
import { createServer } from "node:https";
import { createServer as createTcpServer } from "node:net";
import { execFileSync } from "node:child_process";
import { mkdtemp, writeFile, readFile, chmod, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { once } from "node:events";
import { ManagedTunnel } from "../managed";

test("opt-in URL subscription: verified HTTPS, bounds, no redirects, no secrets, cancel", async () => {
  const temp = await mkdtemp(join(tmpdir(), "vomp-url-fixture-"));
  const file = join(temp, "url.txt");
  const openssl = (args: string[]) => execFileSync("openssl", args, { cwd:temp, stdio:"ignore" });
  openssl(["req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=vomp-url-test-ca","-keyout","ca.key","-out","ca.pem","-addext","basicConstraints=critical,CA:TRUE"]);
  openssl(["req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=127.0.0.1","-keyout","server.key","-out","server.csr"]);
  await writeFile(join(temp,"server.ext"),"subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n");
  openssl(["x509","-req","-in","server.csr","-CA","ca.pem","-CAkey","ca.key","-CAcreateserial","-days","1","-out","server.pem","-extfile","server.ext"]);
  const list = Buffer.from("vless://11111111-2222-4333-8444-555555555555@127.0.0.1:1?security=tls&sni=localhost&type=tcp").toString("base64");
  const seen = new Map<string, number>();
  let closedHangs = 0;
  const server = createServer({
    key: await readFile(join(temp,"server.key")), cert: await readFile(join(temp,"server.pem")),
  }, (req,res) => {
    const url = new URL(req.url!, "https://127.0.0.1");
    seen.set(url.pathname, (seen.get(url.pathname) || 0) + 1);
    res.on("error", () => {});
    if (url.pathname === "/ok") {
      expect(url.searchParams.get("token")).toBe("fixture-secret-token");
      expect(req.headers["proxy-authorization"]).toBeUndefined();
      res.end(list);
    } else if (url.pathname === "/redirect") {
      res.writeHead(302, { Location: "/ok?token=fixture-secret-token" }).end();
    } else if (url.pathname === "/large-header") {
      res.writeHead(200, {"Content-Length": 1024*1024+1});
      res.end(Buffer.alloc(1024*1024+1));
    } else if (url.pathname === "/large-stream") {
      res.write(Buffer.alloc(512*1024)); res.write(Buffer.alloc(512*1024)); res.end("x");
    } else if (url.pathname === "/hang") {
      res.write("partial"); res.on("close",()=>closedHangs++);
    } else res.writeHead(403).end("not authorized");
  });
  server.listen(0,"127.0.0.1");
  await once(server,"listening");
  const port = (server.address() as {port: number}).port;
  const origin = "https://127.0.0.1:" + port;
  const marker = join(temp,"child-check");
  const backend = join(temp,"sing-box");
  // POSIX test fixture only: never launch a real VPN; verify the composed start path.
  if (process.platform !== "win32") await writeFile(backend, `#!/usr/bin/env node
const fs=require("node:fs"), net=require("node:net");
const cfg=JSON.parse(fs.readFileSync(0,"utf8"));
if(cfg.outbounds.length!==1||cfg.route.final!=="vpn"||cfg.inbounds[0].listen!=="127.0.0.1")process.exit(1);
fs.appendFileSync(${JSON.stringify(marker)},process.argv[2]+"\\n");
if(process.argv[2]==="check")process.exit(0);
const server=net.createServer(socket=>{
 socket.on("error",()=>socket.destroy());
 socket.once("data",()=>socket.end("HTTP/1.1 407 Proxy Authentication Required\\r\\nContent-Length: 0\\r\\n\\r\\n"));
});
server.listen(cfg.inbounds[0].listen_port,"127.0.0.1");
process.on("SIGTERM",()=>server.close(()=>process.exit(0)));
`, {mode:0o700});
  const held = createTcpServer();
  held.listen(0,"127.0.0.1"); await once(held,"listening");
  const proxyPort=(held.address() as {port:number}).port;
  await new Promise<void>(resolve=>held.close(()=>resolve()));
  async function put(value: string) { await writeFile(file,value,{mode:0o600}); }
  async function invoke(options: {ca?: boolean; mode?: string; timeout?: number; insecure?: boolean; verbose?: boolean} = {}) {
    const child = Bun.spawn([process.execPath, "-e", `
      import { fetchSubscription, subscriptionConfig } from "./subscription";
      import { ManagedTunnel } from "./managed";
      const i=JSON.parse(await Bun.stdin.text());
      try {
        if(i.mode==="start" || i.mode==="stop") {
          const tunnel=new ManagedTunnel(i.backend,i.file,1,i.port,"url");
          const pending=tunnel.start();
          if(i.mode==="stop") { setTimeout(()=>void tunnel.stop(),400); await pending; }
          else { await pending; tunnel.assertReady(); await tunnel.stop(); }
          console.log(JSON.stringify({ok:true}));
        } else {
          const text=await fetchSubscription(i.file,undefined,i.timeout);
          const cfg=subscriptionConfig(text,1,38271,{username:"dummy",password:"dummy"});
          console.log(JSON.stringify({ok:true,type:cfg.outbounds[0].type}));
        }
      } catch(error) {
        console.log(JSON.stringify({ok:false,error:String(error.message)}));
      }
    `], {
      cwd: join(import.meta.dir,".."),
      env: { PATH: process.env.PATH || "/usr/bin:/bin", HOME:temp,
        ...(options.ca === false ? {} : { NODE_EXTRA_CA_CERTS:join(temp,"ca.pem") }),
        ...(options.insecure ? { NODE_TLS_REJECT_UNAUTHORIZED:"0" } : {}),
        ...(options.verbose ? { BUN_CONFIG_VERBOSE_FETCH:"1" } : {}),
      },
      stdin: new Blob([JSON.stringify({file,backend,port:proxyPort,mode:options.mode,timeout:options.timeout})]),
      stdout:"pipe", stderr:"pipe",
    });
    const [stdout,stderr] = await Promise.all([new Response(child.stdout).text(),new Response(child.stderr).text()]);
    expect(await child.exited).toBe(0);
    expect(stdout + stderr).not.toContain("fixture-secret-token");
    return JSON.parse(stdout);
  }
  const rejected = {ok:false,error:"vpn-for-omp: subscription URL unavailable or rejected"};
  try {
    await put(origin+"/ok?token=fixture-secret-token");
    const configured = new ManagedTunnel(backend,file,1,proxyPort,"url");
    expect(configured.status).toBe("stopped");
    expect(()=>configured.assertReady()).toThrow("not ready");
    expect(seen.size).toBe(0);
    expect(await invoke()).toEqual({ok:true,type:"vless"});
    expect(seen.get("/ok")).toBe(1);
    expect(await invoke({ca:false})).toEqual(rejected);
    expect(await invoke({insecure:true})).toEqual(rejected);
    expect(await invoke({verbose:true})).toEqual(rejected);
    expect(seen.get("/ok")).toBe(1);
    if(process.platform!=="win32") {
      await chmod(file,0o644);
      expect(await invoke()).toEqual(rejected);
      expect(seen.get("/ok")).toBe(1);
      await chmod(file,0o600);
      expect(await invoke({mode:"start"})).toEqual({ok:true});
      expect(seen.get("/ok")).toBe(2);
      expect((await readFile(marker,"utf8")).trim()).toBe("check\nrun");
    }
    const before = seen.get("/ok");
    await put(origin+"/redirect");
    expect(await invoke()).toEqual(rejected);
    expect(seen.get("/ok")).toBe(before);
    for(const path of ["/large-header","/large-stream","/bad"]) {
      await put(origin+path);
      expect(await invoke()).toEqual(rejected);
      expect(seen.get(path)).toBe(1);
    }
    await put(origin+"/hang");
    expect(await invoke({timeout:300})).toEqual(rejected);
    if(process.platform!=="win32") {
      const prior=await readFile(marker,"utf8");
      expect((await invoke({mode:"stop"})).ok).toBe(false);
      expect(await readFile(marker,"utf8")).toBe(prior);
    }
    expect(closedHangs).toBeGreaterThan(0);
    for(const value of [origin.replace("https:","http:"), origin+"/ok\n"+origin+"/bad",
      origin.replace("https://","https://user:password@"), "x".repeat(8193)]) {
      await put(value);
      expect(await invoke()).toEqual(rejected);
    }
  } finally {
    server.closeAllConnections();
    await new Promise<void>(resolve=>server.close(()=>resolve()));
    await rm(temp,{recursive:true,force:true});
  }
}, 30000);
