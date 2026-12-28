import assert from "node:assert/strict";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { once } from "node:events";
import { spawn, execFileSync } from "node:child_process";
import { mkdir, mkdtemp, writeFile, readFile, rm, symlink, copyFile, realpath, lstat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, parse, relative, isAbsolute, sep } from "node:path";
import { fileURLToPath } from "node:url";

const bun = process.env.OMP_TEST_BUN;
const cli = process.env.OMP_TEST_CLI;
assert.ok(bun && cli);
// No ambient proxy variables only inside the disposable Linux loopback-only
// namespace. This makes unauthorized direct access to our synthetic model
// possible, but prevents any external network traffic even on regression.
const directLab = process.env.OMP_TEST_DIRECT_LOOPBACK === "1";
const nativeInstall = process.env.OMP_TEST_NATIVE_INSTALL === "1";
if (directLab) {
  assert.equal(process.platform, "linux"); assert.notEqual(process.getuid!(), 0);
  const status = await readFile("/proc/self/status", "utf8");
  for (const cap of ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"]) assert.match(status, new RegExp(`^${cap}:\\s+0+$`, "m"));
  assert.match(status, /^NoNewPrivs:\s+1$/m);
  const ip = (...args: string[]) => JSON.parse(execFileSync("/usr/sbin/ip", ["-j", ...args], {encoding:"utf8"}));
  assert.deepEqual(ip("link", "show").map((x:{ifname:string})=>x.ifname), ["lo"]);
  for (const family of ["-4", "-6"]) assert.ok(ip(family,"route","show","table","all").every((x:{dev?:string,dst?:string})=>x.dev==="lo"&&x.dst!=="default"));
  console.log("PASS isolated loopback-only namespace; OMP child has no ambient proxy variables");
}
const root = await mkdtemp(join(tmpdir(), "omp-vpn-tls-"));
const home = join(root, "home"), cwd = join(root, "empty");
await mkdir(home); await mkdir(cwd);
// Isolate Windows OMP user/config/temp paths; inherit only ordinary OS
// execution settings, not the runner's credentials or actual user profile.
const childEnv: Record<string, string> = { HOME: home, PATH: process.env.PATH || process.env.Path || "/usr/bin:/bin", TERM: "dumb" };
if (process.platform === "win32") {
  const roaming = join(home, "AppData", "Roaming"), local = join(home, "AppData", "Local"), temp = join(root, "temp");
  await mkdir(roaming, { recursive: true }); await mkdir(local, { recursive: true }); await mkdir(temp);
  Object.assign(childEnv, { USERPROFILE: home, APPDATA: roaming, LOCALAPPDATA: local, TEMP: temp, TMP: temp, TMPDIR: temp,
    XDG_CONFIG_HOME: join(home, ".config"), XDG_DATA_HOME: join(home, ".local", "share"), XDG_CACHE_HOME: join(home, ".cache") });
  const drive = parse(home).root.slice(0, 2);
  if (/^[A-Za-z]:$/.test(drive)) Object.assign(childEnv, { HOMEDRIVE: drive, HOMEPATH: home.slice(2) });
  for (const key of ["SystemRoot", "WINDIR", "SystemDrive", "ComSpec", "PATHEXT", "PROCESSOR_ARCHITECTURE"]) {
    const value = Object.entries(process.env).find(([name]) => name.toLowerCase() === key.toLowerCase())?.[1];
    if (value) childEnv[key] = value;
  }
}
const openssl = (args: string[]) => execFileSync(process.env.OMP_TEST_OPENSSL || "openssl", args, {cwd:root, stdio:"ignore"});
openssl(["req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=vomp-test-ca","-keyout","ca.key","-out","ca.pem","-addext","basicConstraints=critical,CA:TRUE"]);
openssl(["req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=127.0.0.1","-keyout","server.key","-out","server.csr"]);
await writeFile(join(root,"server.ext"),"subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n");
openssl(["x509","-req","-in","server.csr","-CA","ca.pem","-CAkey","ca.key","-CAcreateserial","-days","1","-out","server.pem","-extfile","server.ext"]);
let model = 0, direct = 0, connects = 0, tlsRejected = 0, denied = 0;
const directRequests: Array<{method?:string,path?:string,modelBearer:boolean,proxyAuth:boolean}> = [];
const assertNoDirect = () => assert.equal(direct, 0, JSON.stringify(directRequests));
let requireAuth = false;
const syntheticUser = "external-test-user", syntheticPass = "external-test-password";
const expectedAuth = "Basic " + Buffer.from(syntheticUser + ":" + syntheticPass).toString("base64");
const proxied = new Set<number>(), sockets = new Set<net.Socket>();
const origin = https.createServer({
  key:await readFile(join(root,"server.key")),
  cert:await readFile(join(root,"server.pem")),
}, (req,res) => {
  if (!proxied.has(req.socket.remotePort)) {
    direct++;
    directRequests.push({method:req.method,path:req.url,modelBearer:req.headers.authorization==="Bearer synthetic-only",
      proxyAuth:Boolean(req.headers["proxy-authorization"])});
    res.writeHead(403).end(); return;
  }
  model++;
  assert.equal(req.headers.authorization, "Bearer synthetic-only");
  assert.equal(req.headers["proxy-authorization"], undefined);
  req.resume();
  res.writeHead(200, {"content-type":"text/event-stream"});
  const frame=(delta: Record<string, string>, finish_reason: string | null)=>"data: "+JSON.stringify({
    id:"local-proof", object:"chat.completion.chunk", created:1, model:"synthetic",
    choices:[{index:0,delta,finish_reason}],
  })+"\n\n";
  res.write(frame({role:"assistant",content:"TLS local "},null));
  res.end(frame({content:"proof."},null)+frame({},"stop")+"data: [DONE]\n\n");
});
origin.on("tlsClientError",()=>tlsRejected++);
origin.listen(0,"127.0.0.1"); await once(origin,"listening");
const port=origin.address().port;
const proxy=http.createServer((_req,res)=>res.writeHead(403).end());
proxy.on("connect",(req,socket,head)=>{
  if(req.url!=="127.0.0.1:"+port) { socket.end("HTTP/1.1 403 Forbidden\r\n\r\n"); return; }
  connects++;
  if (requireAuth && req.headers["proxy-authorization"] !== expectedAuth) {
    denied++; socket.end("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\n\r\n"); return;
  }
  sockets.add(socket);
  const upstream=net.connect(port,"127.0.0.1");
  sockets.add(upstream);
  upstream.once("connect",()=>{
    proxied.add(upstream.localPort);
    socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    if(head.length)upstream.write(head);
    socket.pipe(upstream); upstream.pipe(socket);
  });
  socket.on("error",()=>upstream.destroy());
  upstream.on("error",()=>socket.destroy());
  socket.on("close",()=>upstream.destroy());
  upstream.on("close",()=>socket.destroy());
});
proxy.listen(0,"127.0.0.1"); await once(proxy,"listening");
const filename = (name: string) => fileURLToPath(new URL(name,import.meta.url));
async function run({extension="../index.ts",ca=true,extra={},installed=false}: {extension?:string,ca?:boolean,extra?:Record<string,string>,installed?:boolean}={}) {
  const result=spawn(bun,[cli,"--cwd",cwd,"--untrusted-project","--offline",
    ...(installed ? [] : ["--no-extensions","--trusted-extension",filename(extension)]),
    "--model","vpn-for-omp/synthetic","--smol","vpn-for-omp/synthetic",
    "--slow","vpn-for-omp/synthetic","--plan","vpn-for-omp/synthetic",
    "--no-session","--max-time","8s","--print","Local test."],{
      cwd, stdio:["ignore","pipe","pipe"],
      env:{...childEnv,
        OMP_VPN_BASE_URL:"https://127.0.0.1:"+port+"/v1",
        OMP_VPN_MODEL:"synthetic",OMP_VPN_CONTEXT_WINDOW:"8192",OMP_VPN_MAX_TOKENS:"512",
        OMP_VPN_API_KEY:"synthetic-only",OMP_VPN_ALT_BASE_URL:"https://127.0.0.1:"+port+"/alternate/v1",
        OMP_VPN_PROXY:"http://127.0.0.1:"+proxy.address().port,
        ...(directLab ? {} : {HTTP_PROXY:"http://127.0.0.1:1",HTTPS_PROXY:"http://127.0.0.1:1",ALL_PROXY:"http://127.0.0.1:1"}),
        ...(ca?{NODE_EXTRA_CA_CERTS:join(root,"ca.pem")}:{ }), ...extra
      },
    });
  let stdout="",stderr="";
  result.stdout.on("data",x=>stdout+=x); result.stderr.on("data",x=>stderr+=x);
  const timer=setTimeout(()=>result.kill("SIGKILL"),process.platform === "win32" ? 40000 : 15000);
  const code=await new Promise(resolve=>result.on("exit",resolve));clearTimeout(timer);
  return {code,stdout,stderr};
}
try {
  if (nativeInstall) {
    // OMP's ordinary user-level install creates a junction on Windows. The
    // checkout is deliberately independent of the installed OMP node_modules.
    const checkout=join(root,"checkout");
    await mkdir(checkout);
    for(const name of ["package.json","index.ts","managed.ts","subscription.ts","openvpn.ts","awg.ts"]) {
      await copyFile(filename("../"+name),join(checkout,name));
    }
    const installEnv={...childEnv,HTTP_PROXY:"http://127.0.0.1:1",HTTPS_PROXY:"http://127.0.0.1:1",ALL_PROXY:"http://127.0.0.1:1"};
    const plugin=(...args:string[])=>execFileSync(bun,[cli,"plugin",...args],{cwd,env:installEnv,encoding:"utf8",timeout:40000});
    const result=JSON.parse(plugin("install",checkout,"--json"));
    assert.equal(result.name,"vpn-for-omp");
    assert.equal(result.enabled,true);
    assert.deepEqual(result.manifest.extensions,["./index.ts"]);
    const list=()=>JSON.parse(plugin("list","--json")).npm as Array<{name:string,enabled:boolean,path:string}>;
    const installed=list().find(x=>x.name==="vpn-for-omp");
    assert.ok(installed?.enabled);
    const fromHome=relative(home,installed.path);
    assert.ok(fromHome && fromHome!==".." && !fromHome.startsWith(".."+sep) && !isAbsolute(fromHome),"plugin install escaped temporary HOME");
    const canonical=(x:string)=>process.platform==="win32"?x.toLowerCase():x;
    assert.notEqual(canonical(installed.path),canonical(checkout));
    assert.equal(canonical(await realpath(installed.path)),canonical(await realpath(checkout)));
    console.log("PASS ordinary plugin install/list resolves a linked checkout inside disposable user profile");
    requireAuth=true;
    const authFile=join(root,"installed-auth.json"),wrongFile=join(root,"installed-wrong.json");
    await writeFile(authFile,JSON.stringify({username:syntheticUser,password:syntheticPass}),{mode:0o600});
    await writeFile(wrongFile,JSON.stringify({username:syntheticUser,password:"wrong"}),{mode:0o600});
    const good=await run({installed:true,extra:{OMP_VPN_PROXY_AUTH_FILE:authFile}});
    assert.equal(good.code,0,good.stdout+good.stderr);assert.match(good.stdout,/TLS local proof\./);
    assert.equal(model,1);assertNoDirect();assert.ok(connects>0);assert.equal(denied,0);
    console.log("PASS installed stock OMP uses HTTPS/SSE over authenticated CONNECT without manual extension flags");
    const wrong=await run({installed:true,extra:{OMP_VPN_PROXY_AUTH_FILE:wrongFile}});
    assert.notEqual(wrong.code,0);assert.equal(model,1);assertNoDirect();assert.ok(denied>0);
    assert.ok(!(wrong.stdout+wrong.stderr).includes(syntheticPass));
    console.log("PASS installed plugin wrong proxy authentication cannot reach origin");
    const beforeDisable=connects;
    plugin("disable","vpn-for-omp");
    assert.equal(list().find(x=>x.name==="vpn-for-omp")?.enabled,false);
    const disabled=await run({installed:true,extra:{OMP_VPN_PROXY_AUTH_FILE:authFile}});
    assert.notEqual(disabled.code,0);assert.match(disabled.stdout+disabled.stderr,/not found|No model|Unknown model/i);
    assert.equal(model,1);assertNoDirect();assert.equal(connects,beforeDisable);
    plugin("uninstall","vpn-for-omp");
    assert.ok(!list().some(x=>x.name==="vpn-for-omp"));
    await assert.rejects(lstat(installed.path),{code:"ENOENT"});
    assert.equal(JSON.parse(await readFile(join(checkout,"package.json"),"utf8")).name,"vpn-for-omp");
    const uninstalled=await run({installed:true,extra:{OMP_VPN_PROXY_AUTH_FILE:authFile}});
    assert.notEqual(uninstalled.code,0);assert.match(uninstalled.stdout+uninstalled.stderr,/not found|No model|Unknown model/i);
    assert.equal(model,1);assertNoDirect();assert.equal(connects,beforeDisable);
    console.log("PASS disable/uninstall removes alias/link, preserves source checkout and prevents direct inference");
  } else {
  const yes=await run();
  assert.equal(yes.code,0,yes.stdout+yes.stderr);
  assert.match(yes.stdout,/TLS local proof\./);
  assert.equal(model,1); assertNoDirect(); assert.ok(connects>0);
  console.log("PASS OMP HTTPS/SSE over CONNECT; TLS verified using local CA");
  const pre=connects;
  const no=await run({ca:false});
  assert.notEqual(no.code,0,no.stdout+no.stderr);
  assert.equal(model,1); assertNoDirect();
  assert.ok(connects>pre);
  console.log("PASS same local TLS endpoint rejected without CA, no model POST");
  const before=connects;
  const missing=await run({extension:"alternate.ts"});
  assert.notEqual(missing.code,0,missing.stdout+missing.stderr);
  assert.match(missing.stdout+missing.stderr,/not found|No model|Unknown model/i);
  assert.equal(model,1); assertNoDirect(); assert.equal(connects,before);
  console.log("PASS missing exact provider alias does not fall back to another available synthetic provider");
  requireAuth = true;
  const authFile = join(root, "proxy-auth.json"), wrongFile = join(root, "wrong-auth.json");
  const authJson = JSON.stringify({ username: syntheticUser, password: syntheticPass });
  await writeFile(authFile, authJson, { mode: 0o600 });
  await writeFile(wrongFile, JSON.stringify({ username: syntheticUser, password: "wrong" }), { mode: 0o600 });
  const correct = await run({extra:{OMP_VPN_PROXY_AUTH_FILE:authFile}});
  assert.equal(correct.code,0,correct.stdout+correct.stderr);
  assert.match(correct.stdout,/TLS local proof\./);
  assert.equal(model,2); assertNoDirect(); assert.equal(denied,0);
  console.log("PASS OMP external private Basic auth only reaches CONNECT; TLS origin sees no proxy header");
  const authCaConnects = connects;
  const authNoCa = await run({ca:false,extra:{OMP_VPN_PROXY_AUTH_FILE:authFile}});
  assert.notEqual(authNoCa.code,0); assert.equal(model,2); assertNoDirect(); assert.ok(connects>authCaConnects); assert.equal(denied,0);
  console.log("PASS authenticated CONNECT still rejects unknown CA before model POST");
  for (const extra of [{}, {OMP_VPN_PROXY_AUTH_FILE:wrongFile}]) {
    const blocked=await run({extra});
    assert.notEqual(blocked.code,0); assert.equal(model,2); assertNoDirect();
    assert.ok(!(blocked.stdout+blocked.stderr).includes(syntheticPass));
  }
  assert.ok(denied>=2);
  console.log("PASS missing/wrong external proxy credentials rejected before origin");
  const invalidFile = join(root,"invalid.json");
  await writeFile(invalidFile, JSON.stringify({ username: syntheticUser, password: syntheticPass, unexpected: true }), {mode:0o600});
  const sharedFile = join(root,"shared.json");
  await writeFile(sharedFile, authJson, {mode:0o644});
  const symlinkFile = join(root,"symlink.json");
  if (process.platform !== "win32") await symlink(authFile, symlinkFile);
  const beforeOutage = connects;
  const noAuthOutage = await run({extra:{OMP_VPN_PROXY:"http://127.0.0.1:1"}});
  assert.notEqual(noAuthOutage.code,0); assert.equal(model,2); assertNoDirect(); assert.equal(connects,beforeOutage);
  const unchanged = connects;
  for (const extra of [
    {OMP_VPN_PROXY_AUTH_FILE:join(root,"missing.json")},
    {OMP_VPN_PROXY_AUTH_FILE:invalidFile},
    {OMP_VPN_PROXY_AUTH_FILE:root}, // a directory is never a credential file
    ...(process.platform !== "win32" ? [{OMP_VPN_PROXY_AUTH_FILE:symlinkFile}, {OMP_VPN_PROXY_AUTH_FILE:sharedFile}] : []),
    {OMP_VPN_PROXY_AUTH_FILE:authFile, NO_PROXY:"127.0.0.1"},
    {OMP_VPN_PROXY_AUTH_FILE:authFile, OMP_VPN_PROXY:"http://127.0.0.1:1"},
    {OMP_VPN_PROXY_AUTH_FILE:authFile, BUN_CONFIG_VERBOSE_FETCH:"1"},
    {OMP_VPN_PROXY_AUTH_FILE:authFile, NODE_TLS_REJECT_UNAUTHORIZED:"0"},
    {OMP_VPN_PROXY_AUTH_FILE:authFile, OMP_VPN_SUBSCRIPTION_FILE:authFile,
      OMP_VPN_SUBSCRIPTION_INDEX:"1", OMP_VPN_SING_BOX:join(root,"sing-box")},
  ]) {
    const blocked = await run({extra});
    assert.notEqual(blocked.code,0); assert.equal(model,2); assertNoDirect();
    assert.ok(!(blocked.stdout+blocked.stderr).includes(syntheticPass));
  }
  assert.equal(connects, unchanged);
  console.log("PASS invalid/missing/private file guards, verbose/TLS guards and conflicting managed source block before CONNECT");
  // These profiles must never be read or started before the explicit command.
  // Only Windows supplies a real checked binary here; Linux can use an
  // absolute nonexistent path to prove no invocation is needed while stopped.
  const configFile = join(root, "subscription.txt"), urlFile = join(root,"url.txt"), ovpnFile = join(root,"profile.ovpn");
  await writeFile(configFile, "vless://11111111-2222-4333-8444-555555555555@127.0.0.1:1?security=tls&sni=localhost&type=tcp", {mode:0o600});
  await writeFile(urlFile,"https://127.0.0.1:1/synthetic-only",{mode:0o600});
  await writeFile(ovpnFile,"synthetic-not-read-before-start",{mode:0o600});
  if (process.platform === "win32") assert.ok(process.env.OMP_TEST_SING_BOX, "Windows proof needs the pinned config-check backend");
  const singBox = process.env.OMP_TEST_SING_BOX || join(root,"sing-box");
  for (const extra of [{OMP_VPN_SUBSCRIPTION_FILE:configFile,OMP_VPN_SUBSCRIPTION_INDEX:"1"},
    {OMP_VPN_SUBSCRIPTION_URL_FILE:urlFile,OMP_VPN_SUBSCRIPTION_INDEX:"1"}, {OMP_VPN_OPENVPN_FILE:ovpnFile}]) {
    const stopped = await run({extra:{OMP_VPN_SING_BOX:singBox,...extra}});
    assert.notEqual(stopped.code,0); assert.match(stopped.stdout+stopped.stderr,/managed proxy is not ready/);
    assert.equal(model,2); assertNoDirect(); assert.equal(connects,unchanged);
  }
  const awgStoppedOrUnsupported = await run({extra:{OMP_VPN_AWG_BINARY:join(root,process.platform==="win32"?"wireproxy.exe":"wireproxy"), OMP_VPN_AWG_FILE:configFile}});
  assert.notEqual(awgStoppedOrUnsupported.code,0);
  assert.match(awgStoppedOrUnsupported.stdout+awgStoppedOrUnsupported.stderr,process.platform==="win32"?/managed AmneziaWG requires POSIX stdin/:/managed proxy is not ready/);
  assert.equal(model,2); assertNoDirect(); assert.equal(connects,unchanged);
  console.log("PASS stopped local/URL subscription, OpenVPN and AWG aliases do not probe model origin before explicit start");

  }
} finally {
  for(const socket of sockets)socket.destroy();
  proxy.closeAllConnections();origin.closeAllConnections();
  await Promise.all([new Promise(resolve=>proxy.close(resolve)),new Promise(resolve=>origin.close(resolve))]);
  await rm(root, { recursive: true, force: true });
}
