// Strict first-stage cert-only .ovpn importer, not a general OpenVPN command parser.
import { createPrivateKey, X509Certificate } from "node:crypto";
import { isIP } from "node:net";
import { managedProxyInbound, type ProxyAuth } from "./subscription";

const LIMIT = 1024 * 1024;
type Block = "ca" | "cert" | "key" | "tls-auth" | "tls-crypt";

function fail(): never {
  throw new Error("vpn-for-omp: unsupported or invalid OpenVPN profile");
}

function certificatePem(lines: string[] | undefined, ca: boolean) {
  if (!lines) fail();
  const text = lines.join("\n").trim().replace(/\n{2,}/g, "\n");
  const matches = text.match(/-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]+\n)+-----END CERTIFICATE-----/g);
  if (!matches?.length || matches.join("\n") !== text || (!ca && matches.length !== 1)) fail();
  const certificates = matches.map(pem => new X509Certificate(pem));
  if (certificates.some(cert => cert.ca !== ca)) fail();
  return { text, certificates };
}

function keyPem(lines: string[] | undefined) {
  if (!lines) fail();
  const text = lines.join("\n").trim();
  if (!/^-----BEGIN ((?:RSA |EC )?PRIVATE KEY)-----\n(?:[A-Za-z0-9+/=]+\n)+-----END \1-----$/.test(text)) fail();
  return { text, key: createPrivateKey(text) }; // Encrypted keys are deliberately not imported.
}

function staticWrap(lines: string[]) {
  const text = lines.filter(line => line && !line.startsWith("#") && !line.startsWith(";")).join("\n");
  const key = /^-----BEGIN OpenVPN Static key V1-----\n([a-f0-9\n]+)\n-----END OpenVPN Static key V1-----$/i.exec(text);
  if (!key || key[1].replace(/\n/g, "").length !== 512) fail();
  return text;
}

function network(value: string) {
  if (value === "udp") return "udp";
  if (value === "tcp" || value === "tcp-client") return "tcp";
  return fail();
}

export function openVpnConfig(text: string, listenPort: number, auth: ProxyAuth) {
  try {
    if (Buffer.byteLength(text) > LIMIT) fail();
    const directives = new Map<string, string[]>();
    const blocks = new Map<Block, string[]>();
    let block: Block | undefined;
    for (const raw of text.split(/\r?\n/)) {
      const line = raw.trim();
      if (block) {
        if (line === `</${block}>`) block = undefined;
        else {
          if (line.startsWith("<")) fail();
          blocks.get(block)!.push(line);
        }
        continue;
      }
      if (!line || line.startsWith("#") || line.startsWith(";")) continue;
      const match = /^<(ca|cert|key|tls-auth|tls-crypt)>$/.exec(line);
      if (match) {
        block = match[1] as Block;
        if (blocks.has(block)) fail();
        blocks.set(block, []);
        continue;
      }
      const [name, ...args] = line.split(/[ \t]+/);
      if (directives.has(name)) fail();
      directives.set(name, args);
    }
    if (block) fail();

    const take = (name: string, count: number, required = false) => {
      const args = directives.get(name);
      directives.delete(name);
      if (!args) { if (required) fail(); return undefined; }
      if (args.length !== count) fail();
      return args;
    };
    const exact = (name: string, values: string[], required = false) => {
      const args = take(name, values.length, required);
      if (args && values.some((value, i) => value !== args[i])) fail();
    };
    exact("client", [], true);
    exact("dev", ["tun"], true);
    exact("remote-cert-tls", ["server"], true);
    for (const name of ["nobind", "persist-key", "persist-tun", "pull", "tls-client"]) exact(name, []);
    exact("resolv-retry", ["infinite"]);
    const verb = take("verb", 1)?.[0];
    if (verb && !/^[0-5]$/.test(verb)) fail(); // Backend logging remains disabled.
    const transport = network(take("proto", 1, true)![0]);
    const remote = directives.get("remote");
    directives.delete("remote");
    if (!remote || (remote.length !== 2 && remote.length !== 3)) fail();
    const server = remote[0].replace(/^\[|\]$/g, "");
    if (!isIP(server) && !/^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/.test(server)) fail();
    if (!/^\d+$/.test(remote[1]) || Number(remote[1]) < 1 || Number(remote[1]) > 65535) fail();
    if (remote[2] && network(remote[2]) !== transport) fail();
    const verify = take("verify-x509-name", 2, true)!;
    if (verify[1] !== "name" || !/^[A-Za-z0-9._-]{1,253}$/.test(verify[0])) fail();
    const minTLS = take("tls-version-min", 1)?.[0] || "1.2";
    if (minTLS !== "1.2" && minTLS !== "1.3") fail();
    exact("tls-cert-profile", ["preferred"]);
    exact("allow-compression", ["no"]);
    const ciphers = (take("data-ciphers", 1)?.[0] || "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305").split(":");
    if (ciphers.some(value => !["AES-256-GCM","AES-128-GCM","CHACHA20-POLY1305"].includes(value)) ||
        new Set(ciphers).size !== ciphers.length) fail();
    const digest = take("auth", 1)?.[0] || "SHA256";
    if (!["SHA256", "SHA384", "SHA512"].includes(digest)) fail();
    const notify = take("explicit-exit-notify", 1)?.[0];
    if (notify && (transport !== "udp" || !/^[0-3]$/.test(notify))) fail();
    const direction = take("key-direction", 1)?.[0];
    const tlsAuth = blocks.get("tls-auth"), tlsCrypt = blocks.get("tls-crypt");
    if (tlsAuth && tlsCrypt || direction && !tlsAuth) fail();
    const ca = certificatePem(blocks.get("ca"), true);
    const client = certificatePem(blocks.get("cert"), false);
    const key = keyPem(blocks.get("key"));
    if (!client.certificates[0].checkPrivateKey(key.key)) fail();

    // Any directive that is not explicitly interpreted above is rejected,
    // including external files, credentials, scripts, plugins and route changes.
    if (directives.size) fail();
    const tls: Record<string, unknown> = {
      server_name: verify[0], server_name_type: "name", remote_certificate_tls: "server",
      certificate_profile: "preferred", version_min: minTLS,
      certificate: [ca.text], client_certificate: [client.text], client_key: [key.text],
    };
    if (tlsAuth) {
      if (direction !== "0" && direction !== "1") fail();
      tls.control_wrap = {type:"tls_auth", key:[staticWrap(tlsAuth)], direction: direction === "1" ? "client" : "server"};
    } else if (tlsCrypt) {
      tls.control_wrap = {type:"tls_crypt", key:[staticWrap(tlsCrypt)]};
    }

    return {
      log: { disabled: true },
      dns: { servers: [{type:"local",tag:"bootstrap"},
        {type:"openvpn",tag:"vpn-dns",endpoint:"vpn",accept_default_resolvers:true,accept_search_domain:true}], final:"vpn-dns" },
      inbounds: [managedProxyInbound(listenPort, auth)],
      endpoints: [{
        type: "openvpn-client", tag: "vpn", mode: "tls", system: false, route_no_pull: false,
        server, server_port: Number(remote[1]), network: transport, domain_resolver: "bootstrap",
        tls, data_ciphers: ciphers, auth: digest, allow_compression: "no",
        ...(notify ? { explicit_exit_notify: Number(notify) } : {}),
      }],
      route: { rules:[{inbound:"llm-in",action:"resolve",server:"vpn-dns"}], final:"vpn" },
    };
  } catch {
    // Crypto/parsing errors may include private profile material.
    return fail();
  }
}
