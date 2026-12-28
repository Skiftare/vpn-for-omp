// Test-only: real pinned sing-box receiver and stock OMP in a disposable
// loopback-only Linux namespace. No model credentials or host route changes.
import assert from "node:assert/strict";
import { randomUUID, randomBytes } from "node:crypto";
import { spawn, execFileSync, type ChildProcess } from "node:child_process";
import dgram from "node:dgram";
import https from "node:https";
import net from "node:net";
import { once } from "node:events";
import { mkdtemp, mkdir, writeFile, readFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";

const bun = process.env.OMP_TEST_BUN, cli = process.env.OMP_TEST_CLI, singBox = process.env.OMP_TEST_SING_BOX;
assert.ok(bun && cli && singBox);
assert.equal(process.platform, "linux");
assert.notEqual(process.getuid!(), 0);
const self = await readFile("/proc/self/status", "utf8");
for (const cap of ["CapInh","CapPrm","CapEff","CapBnd","CapAmb"]) assert.match(self, new RegExp(`^${cap}:\\s+0+$`, "m"));
assert.match(self, /^NoNewPrivs:\s+1$/m);
function routes() {
  const ip = (...args: string[]) => JSON.parse(execFileSync("/usr/sbin/ip", ["-j",...args], {encoding:"utf8"}));
  assert.deepEqual(ip("link","show").map((x:{ifname:string})=>x.ifname), ["lo"]);
  const rows = ["-4","-6"].flatMap(family=>ip(family,"route","show","table","all"));
  assert.ok(rows.every((x:{dev?:string,dst?:string})=>x.dev==="lo"&&x.dst!=="default"));
  return rows;
}
const beforeRoutes = routes();
const root = await mkdtemp(join(tmpdir(),"omp-sing-box-loopback-"));
const home=join(root,"home"), cwd=join(root,"empty"), certDir=join(root,"empty-certs");
await Promise.all([mkdir(home),mkdir(cwd),mkdir(certDir)]);
const env = {HOME:home,PATH:process.env.PATH||"/usr/bin:/bin",TERM:"dumb"};
const children: ChildProcess[]=[];
const groups = new Set<number>();
let origin: https.Server|undefined;
const delay=(ms:number)=>new Promise(resolve=>setTimeout(resolve,ms));
async function stop(child:ChildProcess) {
  if(child.exitCode!==null||child.signalCode!==null)return;
  const exited=once(child,"exit"); child.kill("SIGTERM");
  if(!await Promise.race([exited.then(()=>true),delay(1000).then(()=>false)])) {child.kill("SIGKILL");await exited;}
}
async function tcpPort() {
  const server=net.createServer();server.listen(0,"127.0.0.1");await once(server,"listening");
  const port=(server.address() as net.AddressInfo).port;
  await new Promise<void>(resolve=>server.close(()=>resolve()));return port;
}
async function udpPort() {
  const socket=dgram.createSocket("udp4");socket.bind(0,"127.0.0.1");await once(socket,"listening");
  const port=socket.address().port;await new Promise<void>(resolve=>socket.close(()=>resolve()));return port;
}
async function proxyClosed(port:number) {
  for(let i=0;i<20;i++) {
    const open=await new Promise<boolean>((resolve,reject)=>{
      const s=net.connect(port,"127.0.0.1");s.once("connect",()=>{s.destroy();resolve(true);});
      s.once("error",e=>(e as NodeJS.ErrnoException).code==="ECONNREFUSED"?resolve(false):reject(e));
      s.setTimeout(300,()=>{s.destroy();reject(new Error("proxy probe timeout"));});
    });
    if(!open)return;
    await delay(50);
  }
  throw new Error("owned managed proxy still listening");
}
// No secret output. Only method, path, source and boolean bearer class.
// Source .2 is assigned by the receiver's explicit bind, .1 by direct OMP.
const trace: Array<{caseId:string,time:string,source?:string,method?:string,path?:string,modelKey:boolean,alternateKey:boolean,proxyAuth:boolean}>=[];
let caseId="";
const ca = join(root,"ca.pem");
const quote=(s:string)=>"'"+s.replaceAll("'","'\\''")+"'";
function cert(name:string, sign:"ca"|"wrong", client=false) {
  const openssl=(args:string[])=>execFileSync("/usr/bin/openssl",args,{cwd:root,env,stdio:"ignore"});
  openssl(["req","-new","-newkey","rsa:2048","-nodes","-subj",client?"/CN=lab-client":"/CN=127.0.0.1","-keyout",name+".key","-out",name+".csr"]);
  openssl(["x509","-req","-in",name+".csr","-CA",sign+".pem","-CAkey",sign+".key","-CAcreateserial","-days","1","-out",name+".pem","-extfile",client?"client.ext":"server.ext"]);
}
function launch(config:object) {
  const text=JSON.stringify(config);
  execFileSync(singBox!,["check","-c","stdin"],{input:text,env,cwd,stdio:["pipe","ignore","ignore"],timeout:5000});
  const child=spawn(singBox!,["run","-c","stdin"],{env,cwd,stdio:["pipe","ignore","pipe"]});
  children.push(child);child.stdin!.end(text);
  let routes=0;let buffer="";
  child.stderr!.on("data",chunk=>{
    buffer+=chunk.toString();
    let boundary:number;
    while((boundary=buffer.indexOf("\n"))>=0) {
      const line=buffer.slice(0,boundary);buffer=buffer.slice(boundary+1);
      if(line.includes("outbound/direct[model]")&&line.includes("outbound connection to"))routes++;
    }
    if(buffer.length>65536)buffer="";
  });
  return {child,connections:()=>routes};
}
async function runOmp(profile:string,port:number,proxy:number,model="vpn-for-omp/synthetic",trusted=true,openvpn=false) {
  const extension=fileURLToPath(new URL("./managed-sing-box-extension.ts",import.meta.url));
  const child=spawn(bun!,[cli!,"--cwd",cwd,"--untrusted-project","--offline","--no-extensions",
    "--trusted-extension",extension,"--model",model,"--smol",model,"--slow",model,"--plan",model,
    "--no-session","--max-time",openvpn?"20s":"8s","--print","Local tunnel proof."],{
    cwd,detached:true,stdio:["ignore","pipe","pipe"],env:{...env,
      OMP_VPN_BASE_URL:`https://${openvpn?"198.51.100.10":"127.0.0.1"}:${port}/v1`,OMP_VPN_ALT_BASE_URL:`https://127.0.0.1:${port}/alternate/v1`,
      OMP_VPN_MODEL:"synthetic",OMP_VPN_CONTEXT_WINDOW:"8192",OMP_VPN_MAX_TOKENS:"512",OMP_VPN_API_KEY:"synthetic-only",
      OMP_VPN_PROXY:`http://127.0.0.1:${proxy}`,
      ...(openvpn?{OMP_VPN_OPENVPN_FILE:profile,OMP_VPN_SING_BOX:singBox!}:{OMP_VPN_SUBSCRIPTION_FILE:profile,OMP_VPN_SUBSCRIPTION_INDEX:"1",OMP_VPN_SING_BOX:join(root,trusted?"trusted":"untrusted","sing-box")}),
      NODE_EXTRA_CA_CERTS:ca,
    }
  });
  children.push(child);if(child.pid)groups.add(child.pid);
  let output="";child.stdout!.on("data",chunk=>{if(output.length<65536)output+=chunk.toString();});child.stderr!.resume();
  const timeout=setTimeout(()=>{if(child.pid)try{process.kill(-child.pid,"SIGKILL");}catch{}},openvpn?40000:18000);
  try {const [code]=await once(child,"exit");await proxyClosed(proxy);return {code,output};}
  finally{clearTimeout(timeout);}
}
function checkTrace(count:number,source?:string,alternate=false) {
  const rows=trace.filter(x=>x.caseId===caseId);
  assert.equal(rows.length,count,JSON.stringify(rows));
  for(const x of rows) {
    assert.equal(x.source,source);assert.equal(x.method,"POST");
    assert.equal(x.path,alternate?"/alternate/v1/chat/completions":"/v1/chat/completions");
    assert.equal(x.modelKey,!alternate);assert.equal(x.alternateKey,alternate);assert.equal(x.proxyAuth,false);
  }
  console.log(JSON.stringify({caseId,originRequests:rows.length,trace:rows}));
}
try {
  const openssl=(args:string[])=>execFileSync("/usr/bin/openssl",args,{cwd:root,env,stdio:"ignore"});
  for(const name of ["ca","wrong"])openssl(["req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=local-"+name,"-keyout",name+".key","-out",name+".pem","-addext","basicConstraints=critical,CA:TRUE"]);
  await writeFile(join(root,"server.ext"),"subjectAltName=IP:127.0.0.1,IP:198.51.100.10\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n");
  await writeFile(join(root,"client.ext"),"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=clientAuth\n");
  cert("receiver","ca");cert("origin","ca");cert("client","ca",true);cert("wrong-client","wrong",true);
  // Only test-local Go trust. The launcher changes no routes, config, TLS flags
  // or invocation arguments; it merely execs the independently pinned binary.
  for(const [name,trust] of [["trusted",ca],["untrusted",join(root,"wrong.pem")]]) {
    await mkdir(join(root,name));
    await writeFile(join(root,name,"sing-box"),`#!/bin/sh\nexport SSL_CERT_FILE=${quote(trust)} SSL_CERT_DIR=${quote(certDir)}\nexec ${quote(singBox)} "$@"\n`,{mode:0o700});
  }
  origin=https.createServer({key:await readFile(join(root,"origin.key")),cert:await readFile(join(root,"origin.pem"))},(req,res)=>{
    trace.push({caseId,time:new Date().toISOString(),source:req.socket.remoteAddress,method:req.method,path:req.url,
      modelKey:req.headers.authorization==="Bearer synthetic-only",alternateKey:req.headers.authorization==="Bearer synthetic-alternate-only",proxyAuth:Boolean(req.headers["proxy-authorization"])});
    req.resume();
    const frame=(delta:object,finish_reason:string|null)=>"data: "+JSON.stringify({id:caseId,object:"chat.completion.chunk",created:1,model:"synthetic",choices:[{index:0,delta,finish_reason}]})+"\n\n";
    res.writeHead(200,{"content-type":"text/event-stream"});
    res.end(frame({role:"assistant",content:"Local protocol proof."},null)+frame({},"stop")+"data: [DONE]\n\n");
  });
  origin.listen(0,"127.0.0.1");await once(origin,"listening");
  const originPort=(origin.address() as net.AddressInfo).port;
  const user=randomUUID(), wrong=randomUUID(), password=randomBytes(24).toString("base64url");
  for(const protocol of ["vless","vmess","hysteria2"] as const) {
    const port=protocol==="hysteria2"?await udpPort():await tcpPort();
    let proxy=await tcpPort();while(proxy===port)proxy=await tcpPort();
    const ws=protocol==="vmess"?{transport:{type:"ws",path:"/synthetic-ws"}}:{};
    const inbound={type:protocol,tag:"receiver",listen:"127.0.0.1",listen_port:port,
      users:[protocol==="hysteria2"?{name:"lab",password}:{name:"lab",uuid:user}],
      tls:{enabled:true,certificate_path:join(root,"receiver.pem"),key_path:join(root,"receiver.key")},...ws};
    const receiver=launch({log:{level:"info"},inbounds:[inbound],
      outbounds:[{type:"direct",tag:"model",inet4_bind_address:"127.0.0.2"}],
      route:{rules:[{ip_cidr:["127.0.0.1/32"],port:[originPort],action:"route",outbound:"model"},{action:"reject"}],final:"model"}});
    await delay(350);assert.equal(receiver.child.exitCode,null,"actual receiver failed to start");
    const link=(valid:boolean)=>protocol==="vless"?`vless://${valid?user:wrong}@127.0.0.1:${port}?security=tls&sni=127.0.0.1&type=tcp`:
      protocol==="vmess"?"vmess://"+Buffer.from(JSON.stringify({v:"2",add:"127.0.0.1",port:String(port),id:valid?user:wrong,aid:"0",scy:"auto",net:"ws",type:"none",path:"/synthetic-ws",tls:"tls",sni:"127.0.0.1"})).toString("base64"):
      `hysteria2://${valid?password:wrong}@127.0.0.1:${port}?sni=127.0.0.1`;
    const profile=join(root,protocol+".txt"), badProfile=join(root,protocol+"-bad.txt");
    await writeFile(profile,link(true),{mode:0o600});await writeFile(badProfile,link(false),{mode:0o600});
    caseId=protocol+"/positive";
    let result=await runOmp(profile,originPort,proxy);
    assert.equal(result.code,0,`${caseId}: actual OMP failed`);assert.match(result.output,/Local protocol proof\./);
    checkTrace(1,"127.0.0.2");assert.ok(receiver.connections()>0,"receiver did not log model connection");
    console.log(JSON.stringify({caseId,receiverConnections:receiver.connections(),protocol,backend:"sing-box 1.14.11",transport:protocol==="hysteria2"?"QUIC/UDP":protocol==="vmess"?"WS/TLS/TCP":"TLS/TCP"}));
    const received=receiver.connections();
    caseId=protocol+"/alternate-direct";
    result=await runOmp(profile,originPort,proxy,"alternate/synthetic");
    assert.equal(result.code,0);assert.match(result.output,/Local protocol proof\./);
    checkTrace(1,"127.0.0.1",true);assert.equal(receiver.connections(),received);
    caseId=protocol+"/wrong-auth";
    result=await runOmp(badProfile,originPort,proxy);
    assert.ok(typeof result.code==="number"&&result.code!==0,"expected normal failure");checkTrace(0);assert.equal(receiver.connections(),received);
    caseId=protocol+"/untrusted-receiver-ca";
    result=await runOmp(profile,originPort,proxy,"vpn-for-omp/synthetic",false);
    assert.ok(typeof result.code==="number"&&result.code!==0,"expected normal failure");checkTrace(0);assert.equal(receiver.connections(),received);
    await stop(receiver.child);
    caseId=protocol+"/receiver-outage";
    result=await runOmp(profile,originPort,proxy);
    assert.ok(typeof result.code==="number"&&result.code!==0,"expected normal failure");checkTrace(0);
    assert.deepEqual(routes(),beforeRoutes);
    console.log("PASS "+protocol+": real receiver, direct alternate, invalid auth, untrusted receiver CA, outage; no routes changed");
  }

  // Both real OpenVPN endpoints run entirely in their own userspace IP stacks.
  // TEST-NET target is deliberately unreachable through the host's only
  // interface (lo). The server maps only this one virtual model port to the
  // local TLS fixture, marking its source .2 like the other receivers.
  const virtual = "198.51.100.10";
  const directReachable = await new Promise<boolean>(resolve=>{
    const socket=net.connect(originPort,virtual);
    socket.once("connect",()=>{socket.destroy();resolve(true);});
    socket.once("error",()=>resolve(false));
    socket.setTimeout(500,()=>{socket.destroy();resolve(false);});
  });
  assert.equal(directReachable,false);
  for(const network of ["udp","tcp"] as const) {
    const protocol="openvpn-"+network;
    const port=network==="udp"?await udpPort():await tcpPort();
    let proxy=await tcpPort();while(proxy===port)proxy=await tcpPort();
    const receiver=launch({log:{level:"info"},endpoints:[{
      type:"openvpn-server",tag:"receiver",system:false,mode:"tls",network,listen:"127.0.0.1",listen_port:port,
      address:["192.0.2.1/24"],topology:"subnet",tls:{certificate_path:join(root,"receiver.pem"),
        key_path:join(root,"receiver.key"),client_certificate_path:ca,verify_client_certificate:"require",
        client_name:"lab-client",client_name_type:"name",remote_certificate_tls:"client",certificate_profile:"preferred",version_min:"1.2"},
      data_ciphers:["AES-256-GCM"],auth:"SHA256",push:{routes:[virtual+"/32"]},
    }],outbounds:[{type:"direct",tag:"model",inet4_bind_address:"127.0.0.2"}],
      route:{rules:[{ip_cidr:[virtual+"/32"],port:[originPort],action:"route",outbound:"model",override_address:"127.0.0.1"},{action:"reject"}],final:"model"}});
    await delay(350);assert.equal(receiver.child.exitCode,null,"actual OpenVPN receiver failed to start");
    const pem=async(name:string)=>(await readFile(join(root,name),"utf8")).trim();
    const profileText=async(client:string,caName:string)=>[
      "client","dev tun","proto "+(network==="tcp"?"tcp-client":"udp"),"remote 127.0.0.1 "+port,
      "remote-cert-tls server","verify-x509-name 127.0.0.1 name","tls-cert-profile preferred","allow-compression no",
      "data-ciphers AES-256-GCM","auth SHA256",
      "<ca>",await pem(caName+".pem"),"</ca>","<cert>",await pem(client+".pem"),"</cert>","<key>",await pem(client+".key"),"</key>","",
    ].join("\n");
    const profile=join(root,protocol+".ovpn"), badClient=join(root,protocol+"-bad-client.ovpn"),badCA=join(root,protocol+"-bad-ca.ovpn");
    await writeFile(profile,await profileText("client","ca"),{mode:0o600});
    await writeFile(badClient,await profileText("wrong-client","ca"),{mode:0o600});
    await writeFile(badCA,await profileText("client","wrong"),{mode:0o600});
    caseId=protocol+"/positive";
    let result=await runOmp(profile,originPort,proxy,"vpn-for-omp/synthetic",true,true);
    assert.equal(result.code,0,`${caseId}: actual OMP failed`);assert.match(result.output,/Local protocol proof\./);
    checkTrace(1,"127.0.0.2");assert.ok(receiver.connections()>0);
    console.log(JSON.stringify({caseId,receiverConnections:receiver.connections(),protocol,backend:"sing-box 1.14.11",transport:"TLS/OpenVPN/"+network,virtualDestination:virtual}));
    const received=receiver.connections();
    caseId=protocol+"/alternate-direct";
    result=await runOmp(profile,originPort,proxy,"alternate/synthetic",true,true);
    assert.equal(result.code,0);assert.match(result.output,/Local protocol proof\./);
    checkTrace(1,"127.0.0.1",true);assert.equal(receiver.connections(),received);
    for(const [suffix,invalid] of [["wrong-client-certificate",badClient],["untrusted-server-ca",badCA]]) {
      caseId=protocol+"/"+suffix;
      result=await runOmp(invalid,originPort,proxy,"vpn-for-omp/synthetic",true,true);
      assert.ok(typeof result.code==="number"&&result.code!==0,"expected normal failure");checkTrace(0);assert.equal(receiver.connections(),received);
    }
    await stop(receiver.child);
    caseId=protocol+"/receiver-outage";
    result=await runOmp(profile,originPort,proxy,"vpn-for-omp/synthetic",true,true);
    assert.ok(typeof result.code==="number"&&result.code!==0,"expected normal failure");checkTrace(0);
    assert.deepEqual(routes(),beforeRoutes);
    console.log("PASS "+protocol+": real cert-authenticated userspace receiver, direct alternate, invalid certificates, outage; no routes changed");
  }
}finally{
  for(const pid of groups)try{process.kill(-pid,"SIGKILL");}catch{}
  for(const child of children)await stop(child);
  if(origin){origin.closeAllConnections();await new Promise<void>(resolve=>origin!.close(()=>resolve()));}
  await rm(root,{recursive:true,force:true});
}
