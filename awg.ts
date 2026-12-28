// Strict, single-peer AmneziaWG guest .conf subset. All cryptography and
// packet handling remain in the explicitly installed awg-wireproxy backend.
import { isIP } from "node:net";
import type { ProxyAuth } from "./subscription";

function fail(): never { throw new Error("vpn-for-omp: unsupported or invalid AmneziaWG profile"); }
const obfuscation = ["Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4", "I5",
  "HeaderProtectionKey", "ContentPaddingAddition", "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime", "KeepaliveTimeout", "MaxHandshakeAttempts", "RandomTrailers", "DisableCookies"];
const interfaceKeys = ["PrivateKey", "Address", "DNS", "MTU", ...obfuscation];
const peerKeys = ["PublicKey", "PresharedKey", "Endpoint", "AllowedIPs", "PersistentKeepalive"];
function key(value: string) {
  return /^[A-Za-z0-9+/]{43}=$/.test(value) && Buffer.from(value, "base64").toString("base64") === value;
}
function number(value: string, limit: number, range = false) {
  const parts = value.split("-");
  return parts.length <= (range ? 2 : 1) && parts.every(p => /^(?:0|[1-9]\d{0,9})$/.test(p) && Number(p) <= limit) &&
    (parts.length === 1 || Number(parts[0]) <= Number(parts[1]));
}
function ipList(value: string, prefix: "none" | "host" | "any") {
  return value.split(",").every(raw => {
    const [addr, bits, extra] = raw.trim().split("/");
    const family = isIP(addr), max = family === 4 ? 32 : 128;
    return family && extra === undefined && (prefix === "none" ? bits === undefined :
      bits !== undefined && number(bits, max) && (prefix !== "host" || Number(bits) === max));
  });
}
function endpoint(value: string) {
  const match = /^(\[[0-9a-f:.]+\]|[A-Za-z0-9][A-Za-z0-9.-]{0,252}):(\d{1,5})$/i.exec(value);
  return match && Number(match[2]) >= 1 && Number(match[2]) <= 65535 &&
    (match[1].startsWith("[") ? isIP(match[1].slice(1, -1)) === 6 : !match[1].includes(".."));
}
function valueFor(name: string, value: string): string {
  // Canonical allowlisted values prevent INI interpolation, continuation,
  // hidden comments, environment substitution and extra section injection.
  if (["PrivateKey", "PublicKey", "PresharedKey"].includes(name)) { if (!key(value)) fail(); }
  else if (name === "HeaderProtectionKey") { if (!key(value) && !/^[0-9a-f]{64}$/i.test(value)) fail(); }
  else if (name === "Address") { if (!ipList(value, "host")) fail(); }
  else if (name === "DNS") { if (!ipList(value, "none")) fail(); }
  else if (name === "AllowedIPs") { if (!ipList(value, "any")) fail(); }
  else if (name === "Endpoint") { if (!endpoint(value)) fail(); }
  else if (name === "RandomTrailers" || name === "DisableCookies") {
    // Native Amnezia exports use on/off; awg-wireproxy's bool parser uses true/false.
    if (["on", "true", "1"].includes(value.toLowerCase())) return "true";
    if (["off", "false", "0"].includes(value.toLowerCase())) return "false";
    fail();
  } else if (/^I[1-5]$/.test(name)) {
    if (value.length > 8192 || !/^(?:<b 0x(?:[0-9a-fA-F]{2})+>|<r[cd]? (?:0|[1-9]\d{0,3})>|<t>)*$/.test(value) ||
        [...value.matchAll(/<r[cd]? (\d+)>/g)].some(m => Number(m[1]) > 1000) ||
        (value.match(/<t>/g) ?? []).length > 1) fail();
  } else if (/^H[1-4]$/.test(name)) { if (!number(value, 0xffffffff, true)) fail(); }
  else if (["MTU", "Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4"].includes(name)) {
    if (!number(value, 65535) || (name === "MTU" && Number(value) < 576)) fail();
  } else if (!number(value, 65535, true)) fail();
  return value;
}

export function awgConfig(profile: string, port: number, auth: ProxyAuth): string {
  if (Buffer.byteLength(profile) > 1024 * 1024 || !Number.isInteger(port) || port < 1 || port > 65535 ||
      !/^[A-Za-z0-9._~-]{1,256}$/.test(auth.username) || !/^[A-Za-z0-9._~-]{1,256}$/.test(auth.password)) fail();
  const sections = { Interface: new Map<string, string>(), Peer: new Map<string, string>() };
  let current: keyof typeof sections | undefined;
  const seen = new Set<string>();
  for (const raw of profile.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) continue;
    const header = /^\[(Interface|Peer)\]$/i.exec(line);
    if (header) {
      current = header[1].toLowerCase() === "interface" ? "Interface" : "Peer";
      if (seen.has(current)) fail();
      seen.add(current); continue;
    }
    const field = /^([A-Za-z][A-Za-z0-9]*)[ \t]*=[ \t]*(.*)$/.exec(line);
    if (!field || !current) fail();
    const name = (current === "Interface" ? interfaceKeys : peerKeys).find(k => k.toLowerCase() === field[1].toLowerCase());
    if (!name || sections[current].has(name)) fail();
    sections[current].set(name, valueFor(name, field[2]));
  }
  if (!["PrivateKey", "Address", "DNS"].every(k => sections.Interface.has(k)) ||
      !["PublicKey", "Endpoint", "AllowedIPs"].every(k => sections.Peer.has(k)) ||
      !obfuscation.some(k => sections.Interface.has(k))) fail();
  // The pinned backend bounds junk-packet count/sizes, but its pair check
  // only compares explicitly supplied min/max. Refuse ambiguous defaults.
  const jc = sections.Interface.get("Jc"), jmin = sections.Interface.get("Jmin"), jmax = sections.Interface.get("Jmax");
  if ((jmin === undefined) !== (jmax === undefined) ||
      (jc !== undefined && (Number(jc) < 1 || Number(jc) > 128 || jmin === undefined)) ||
      (jmin !== undefined && jmax !== undefined && (Number(jmin) > Number(jmax) || Number(jmax) > 1280))) fail();
  const format = (name: keyof typeof sections) => `[${name}]\n` + [...sections[name]].map(([k, v]) => `${k} = ${v}\n`).join("");
  return format("Interface") + "\n" + format("Peer") +
    `\n[http]\nBindAddress = 127.0.0.1:${port}\nUsername = ${auth.username}\nPassword = ${auth.password}\n`;
}
