// Local, explicitly selected subscription only. Never fetch or print a link.
import { constants } from "node:fs";
import { lstat, open } from "node:fs/promises";
import { isIP } from "node:net";

const LIMIT = 1024 * 1024;
export type ProxyAuth = { username: string; password: string };

function fail(): never {
  throw new Error("vpn-for-omp: unsupported or invalid subscription entry");
}

function base64Text(input: string): string {
  const clean = input.replace(/\s/g, "");
  if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(clean) || clean.replace(/=/g, "").length % 4 === 1) fail();
  return new TextDecoder("utf-8", { fatal: true }).decode(Buffer.from(clean, "base64"));
}

function string(value: unknown): string {
  if (typeof value !== "string" && typeof value !== "number" && typeof value !== "boolean") return "";
  return String(value);
}

function port(value: unknown): number {
  const p = Number(value);
  if (!Number.isInteger(p) || p < 1 || p > 65535) fail();
  return p;
}

function host(value: string): string {
  const result = value.replace(/^\[|\]$/g, "");
  if (!isIP(result) && (!/^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/.test(result) || result.includes(".."))) fail();
  return result;
}

function uuid(value: string): string {
  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(value)) fail();
  return value;
}

function safeFlags(...values: string[]) {
  if (values.some(value => value && value !== "0" && value !== "false")) fail();
}

function fields(data: Record<string, unknown>, known: string[]) {
  for (const [key, value] of Object.entries(data)) {
    if (!known.includes(key) && value !== "" && value !== undefined && value !== null) fail();
  }
}

function tls(server: string, sni: string, fp: string, alpn: string) {
  const value: Record<string, unknown> = {
    enabled: true, insecure: false, server_name: host(sni || server),
  };
  if (fp) {
    if (!["chrome","firefox","safari","edge","ios","android"].includes(fp)) fail();
    value.utls = { enabled: true, fingerprint: fp };
  }
  if (alpn) {
    const list = alpn.split(",");
    if (list.some(item => !["h2","http/1.1","h3"].includes(item))) fail();
    value.alpn = list;
  }
  return value;
}

function transport(type: string, path: string, header: string, service: string) {
  if (!type || type === "tcp" || type === "raw") {
    if (header || service || (path && path !== "/")) fail();
    return {};
  }
  if (type === "ws") {
    if (service || (path && !path.startsWith("/"))) fail();
    return { transport: { type: "ws", path: path || "/", ...(header ? { headers: { Host: host(header) } } : {}) } };
  }
  if (type === "grpc") {
    if (header || (path && path !== "/") || !service || /[\s\x00-\x1f]/.test(service)) fail();
    return { transport: { type: "grpc", service_name: service } };
  }
  return fail();
}

function fromLink(raw: string): Record<string, unknown> {
  if (raw.startsWith("vmess://")) {
    const data = JSON.parse(base64Text(raw.slice(8))) as Record<string, unknown>;
    if (!data || Array.isArray(data) || typeof data !== "object") fail();
    if (Object.values(data).some(value => !["string","number","boolean"].includes(typeof value))) fail();
    fields(data, ["v","ps","add","port","id","aid","scy","net","type","host","path","tls","sni","fp","alpn","allowInsecure","insecure"]);
    const get = (key: string) => string(data[key]);
    safeFlags(get("allowInsecure"), get("insecure"));
    if ((get("v") && get("v") !== "2") || get("tls") !== "tls" ||
        (get("aid") && get("aid") !== "0") || (get("type") && get("type") !== "none")) fail();
    const security = get("scy") || "auto";
    if (!["auto","aes-128-gcm","chacha20-poly1305"].includes(security)) fail();
    const server = host(get("add"));
    return { type: "vmess", server, server_port: port(get("port")), uuid: uuid(get("id")),
      alter_id: 0, security, tls: tls(server, get("sni"), get("fp"), get("alpn")),
      ...transport(get("net"), get("net") === "grpc" ? "" : get("path"), get("host"),
        get("net") === "grpc" ? get("path") : "") };
  }
  const link = new URL(raw);
  if (link.pathname && link.pathname !== "/") fail();
  const data = Object.fromEntries(link.searchParams);
  if ([...link.searchParams.keys()].length !== Object.keys(data).length) fail();
  const get = (key: string) => data[key] || "";
  const server = host(link.hostname);
  const remote = { server, server_port: port(link.port || (["hysteria2:", "hy2:"].includes(link.protocol) ? "443" : "")) };
  safeFlags(get("allowInsecure"), get("insecure"));
  if (link.protocol === "vless:") {
    fields(data, ["encryption","security","sni","fp","alpn","type","flow","pbk","sid","host","path","serviceName","allowInsecure","insecure","headerType","mode"]);
    if (link.password || (get("encryption") && get("encryption") !== "none") ||
        (get("headerType") && get("headerType") !== "none") ||
        (get("mode") && get("mode") !== "gun") ||
        (get("flow") && get("flow") !== "xtls-rprx-vision")) fail();
    const mode = get("security");
    if (mode !== "tls" && mode !== "reality") fail();
    const secure = tls(server, get("sni"), get("fp") || (mode === "reality" ? "chrome" : ""), get("alpn"));
    if (mode === "reality") {
      if (!/^[A-Za-z0-9_-]{43}$/.test(get("pbk")) || !/^(?:[0-9a-f]{2}){0,8}$/i.test(get("sid"))) fail();
      secure.reality = { enabled: true, public_key: get("pbk"), short_id: get("sid") };
    } else if (get("pbk") || get("sid")) fail();
    return { type: "vless", ...remote, uuid: uuid(decodeURIComponent(link.username)),
      ...(get("flow") ? { flow: get("flow") } : {}), tls: secure,
      ...transport(get("type"), get("path"), get("host"), get("serviceName")) };
  }
  if (link.protocol === "hysteria2:" || link.protocol === "hy2:") {
    fields(data, ["sni","insecure","allowInsecure","obfs","obfs-password"]);
    const password = decodeURIComponent(link.username + (link.password ? ":" + link.password : ""));
    if (!password || /[\x00-\x1f]/.test(password)) fail();
    const obfs = get("obfs");
    if (obfs && (obfs !== "salamander" || !get("obfs-password"))) fail();
    if (!obfs && get("obfs-password")) fail();
    return { type: "hysteria2", ...remote, password, tls: tls(server, get("sni"), "", ""),
      ...(obfs ? { obfs: { type: obfs, password: get("obfs-password") } } : {}) };
  }
  return fail();
}

export function subscriptionConfig(text: string, index: number, listenPort: number, auth: ProxyAuth) {
  try {
    if (Buffer.byteLength(text) > LIMIT || !Number.isSafeInteger(index) || index < 1 ||
        !auth?.username || !auth.password || /[:\x00-\x1f]/.test(auth.username) ||
        /[\x00-\x1f]/.test(auth.password)) fail();
    const plain = /^[a-z][a-z0-9+.-]*:\/\//i.test(text.trim()) ? text : base64Text(text);
    const lines = plain.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
    const outbound = fromLink(lines[index - 1] || "");
    return {
      log: { disabled: true },
      dns: { servers: [{ type: "local", tag: "bootstrap" }] },
      inbounds: [{ type: "http", tag: "llm-in", listen: "127.0.0.1", listen_port: port(listenPort),
        users: [{ username: auth.username, password: auth.password }], set_system_proxy: false }],
      outbounds: [{ ...outbound, tag: "vpn", network: "tcp", domain_resolver: "bootstrap" }],
      route: { final: "vpn" },
    };
  } catch {
    // WHATWG URL/JSON errors may contain the secret input.
    return fail();
  }
}

export async function readSubscription(path: string) {
  try {
    const before = await lstat(path);
    if (!before.isFile() || before.size > LIMIT) fail();
    // Reject links and special files, and bound the read even if a file grows.
    const file = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
    try {
      const info = await file.stat();
      if (!info.isFile() || info.size > LIMIT || info.dev !== before.dev || info.ino !== before.ino) fail();
      const bytes = Buffer.alloc(LIMIT + 1);
      let offset = 0;
      while (offset < bytes.length) {
        const { bytesRead } = await file.read(bytes, offset, bytes.length - offset, null);
        if (!bytesRead) break;
        offset += bytesRead;
      }
      if (offset > LIMIT) fail();
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, offset));
    } finally { await file.close(); }
  } catch { return fail(); }
}
