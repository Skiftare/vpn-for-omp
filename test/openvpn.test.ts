import { test, expect } from "bun:test";
import { execFileSync } from "node:child_process";
import { mkdtemp, writeFile, readFile, chmod, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:net";
import { once } from "node:events";
import { openVpnConfig } from "../openvpn";
import { ManagedTunnel } from "../managed";

test("strict OpenVPN profile: real sing-box check, internal endpoint/DNS and no fallback", async () => {
  const temp = await mkdtemp(join(tmpdir(),"vomp-ovpn-"));
  const openssl = (args: string[]) => execFileSync("openssl",args,{cwd:temp,stdio:"ignore"});
  openssl(["req","-x509","-newkey","rsa:2048","-nodes","-days","1","-sha256","-subj","/CN=fixture-ca","-keyout","ca.key","-out","ca.pem","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign"]);
  openssl(["req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=fixture-client","-keyout","client.key","-out","client.csr"]);
  await writeFile(join(temp,"client.ext"),"basicConstraints=critical,CA:FALSE\nextendedKeyUsage=clientAuth\nkeyUsage=digitalSignature\n");
  openssl(["x509","-req","-in","client.csr","-CA","ca.pem","-CAkey","ca.key","-CAcreateserial","-days","1","-sha256","-out","client.pem","-extfile","client.ext"]);
  const ca = await readFile(join(temp,"ca.pem"),"utf8");
  const cert = await readFile(join(temp,"client.pem"),"utf8");
  const key = await readFile(join(temp,"client.key"),"utf8");
  const wrap = "-----BEGIN OpenVPN Static key V1-----\n" + "ab".repeat(16).concat("\n").repeat(16) + "-----END OpenVPN Static key V1-----";
  const profile = "client\ndev tun\nproto udp\nremote 127.0.0.1 1\nremote-cert-tls server\nverify-x509-name fixture-server name\nnobind\npersist-key\npersist-tun\n" +
    "<ca>\n"+ca+"</ca>\n<cert>\n"+cert+"</cert>\n<key>\n"+key+"</key>\n";
  const auth = {username:"fixture",password:"synthetic"};
  const config = openVpnConfig(profile,38271,auth);
  try {
    expect(config.inbounds[0]).toMatchObject({type:"http",listen:"127.0.0.1",set_system_proxy:false,users:[auth]});
    expect(config.endpoints).toHaveLength(1);
    expect(config.endpoints[0]).toMatchObject({type:"openvpn-client",tag:"vpn",mode:"tls",system:false,domain_resolver:"bootstrap",allow_compression:"no"});
    expect(config.endpoints[0].tls).toMatchObject({server_name:"fixture-server",server_name_type:"name",remote_certificate_tls:"server",certificate_profile:"preferred",version_min:"1.2"});
    expect(config.route).toEqual({rules:[{inbound:"llm-in",action:"resolve",server:"vpn-dns"}],final:"vpn"});
    expect(config.dns.final).toBe("vpn-dns");
    expect(config.dns.servers[1]).toMatchObject({type:"openvpn",endpoint:"vpn",accept_default_resolvers:true});
    expect(config).not.toHaveProperty("outbounds");
    expect(JSON.stringify(config)).not.toContain('"type":"direct"');
    expect(JSON.stringify(config)).not.toContain('"type":"tun"');

    for (const bad of [
      "script-security 2", "up /tmp/fixture-secret", "plugin /tmp/bad", "auth-user-pass", "auth-user-pass /tmp/fixture-secret",
      "ca /tmp/bad", "cert /tmp/bad", "key /tmp/bad", "config other.ovpn", "tls-verify command",
      "remote 127.0.0.2 1", "secret path", "cipher NONE", "data-ciphers AES-128-CBC", "data-ciphers-fallback AES-128-CBC",
      "auth SHA1", "tls-version-min 1.0", "tls-cert-profile insecure", "compress lz4", "comp-lzo yes",
      "allow-compression yes", "route-nopull", "redirect-gateway def1", "route 10.0.0.0 255.0.0.0", "key-direction 1",
      "<connection>\nremote 127.0.0.1 1\n</connection>",
    ]) expect(()=>openVpnConfig(profile+bad,38271,auth)).toThrow("unsupported or invalid OpenVPN profile");
    for (const bad of [profile.replace("remote-cert-tls server","remote-cert-tls client"),
      profile.replace("verify-x509-name fixture-server name\n",""),
      profile.replace("fixture-server name","fixture-server name-prefix"),
      profile.replace(ca,cert), profile.replace(key,await readFile(join(temp,"ca.key"),"utf8"))]) {
      expect(()=>openVpnConfig(bad,38271,auth)).toThrow("unsupported or invalid OpenVPN profile");
    }

    const binary = process.env.OMP_TEST_SING_BOX;
    if (binary) {
      for (const fixture of [profile,profile.replace("proto udp","proto tcp-client"),
        profile+"<tls-crypt>\n"+wrap+"\n</tls-crypt>\n",
        profile+"key-direction 1\n<tls-auth>\n"+wrap+"\n</tls-auth>\n"]) {
        const child = Bun.spawn([binary,"check","-c","stdin"], {
          stdin:new Blob([JSON.stringify(openVpnConfig(fixture,38271,auth))]),
          stdout:"ignore",stderr:"pipe",
        });
        const error=await new Response(child.stderr).text();
        expect(await child.exited,error).toBe(0);
      }
    }

    if (process.platform !== "win32") {
      const file=join(temp,"profile.ovpn");
      const backend=join(temp,"sing-box");
      const marker=join(temp,"lifecycle.txt");
      await writeFile(file,profile,{mode:0o600});
      await writeFile(backend,`#!/usr/bin/env node
const fs=require("node:fs"),net=require("node:net"),assert=require("node:assert/strict");
assert.deepEqual(process.argv.slice(3),["-c","stdin"]);
const cfg=JSON.parse(fs.readFileSync(0,"utf8"));
assert.equal(cfg.endpoints[0].type,"openvpn-client");
assert.equal(cfg.endpoints[0].system,false);
assert.equal(cfg.route.final,"vpn");
assert.equal(cfg.dns.final,"vpn-dns");
assert.equal(cfg.outbounds,undefined);
assert.equal(process.env.OMP_VPN_API_KEY,undefined);
fs.appendFileSync(${JSON.stringify(marker)},process.argv[2]+"\\n");
if(process.argv[2]==="check")process.exit(0);
const server=net.createServer(socket=>{
 socket.on("error",()=>socket.destroy());
 socket.once("data",()=>socket.end("HTTP/1.1 407 Proxy Authentication Required\\r\\nContent-Length: 0\\r\\n\\r\\n"));
});
server.listen(cfg.inbounds[0].listen_port,"127.0.0.1");
process.on("SIGTERM",()=>server.close(()=>process.exit(0)));
`,{mode:0o700});
      const held=createServer();held.listen(0,"127.0.0.1");await once(held,"listening");
      const port=(held.address() as {port:number}).port;
      await new Promise<void>(resolve=>held.close(()=>resolve()));
      const tunnel = new ManagedTunnel(backend,file,1,port,"openvpn");
      try {
        expect(()=>tunnel.assertReady()).toThrow("not ready");
        await chmod(file,0o644);
        await expect(tunnel.start()).rejects.toThrow("could not start");
        expect(tunnel.status).toBe("stopped");
        await chmod(file,0o600);
        await tunnel.start();
        tunnel.assertReady();
        await tunnel.stop();
        expect(tunnel.status).toBe("stopped");
        expect((await readFile(marker,"utf8")).trim()).toBe("check\nrun");
      } finally { await tunnel.stop(); }
    }
  } finally { await rm(temp,{recursive:true,force:true}); }
},30000);
