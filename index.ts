import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";
import type { Model } from "@oh-my-pi/pi-ai";
import { streamOpenAICompletions } from "@oh-my-pi/pi-ai/providers/openai-completions";
import { ManagedTunnel } from "./managed";
import { readProxyAuth } from "./subscription";
import { isAbsolute } from "node:path";

const provider = "vpn-for-omp";

function endpoint(value: string | undefined, loopbackOnly = false): URL {
  const url = new URL(value ?? "");
  const loopback = url.hostname === "127.0.0.1" && url.protocol === "http:";
  if (url.username || url.password || url.search || url.hash ||
      (loopbackOnly ? !loopback || !url.port || url.pathname !== "/" :
        !loopback && url.protocol !== "https:")) {
    throw new Error("vpn-for-omp: invalid endpoint");
  }
  return url;
}

function positiveInteger(name: string): number {
  const value = Number(process.env[name]);
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new Error(`vpn-for-omp: ${name} must be a positive integer`);
  }
  return value;
}

function assertProxyAllowed() {
  // Bun NO_PROXY can bypass even an explicit proxy option.
  if (process.env.NO_PROXY?.trim() || process.env.no_proxy?.trim()) {
    throw new Error("vpn-for-omp: NO_PROXY is set; refusing unverified proxy bypass");
  }
}

export default function vpnForOmp(pi: ExtensionAPI) {
  const rawProxy = process.env.OMP_VPN_PROXY;
  const proxyUrl = endpoint(rawProxy, true);
  const proxy = proxyUrl.origin;
  const file = process.env.OMP_VPN_SUBSCRIPTION_FILE;
  const urlFile = process.env.OMP_VPN_SUBSCRIPTION_URL_FILE;
  const openVpnFile = process.env.OMP_VPN_OPENVPN_FILE;
  const awgFile = process.env.OMP_VPN_AWG_FILE;
  const awgBinary = process.env.OMP_VPN_AWG_BINARY;
  if ([file, urlFile, openVpnFile, awgFile].filter(Boolean).length > 1) {
    throw new Error("vpn-for-omp: choose one profile source");
  }
  const binary = process.env.OMP_VPN_SING_BOX;
  const selection = process.env.OMP_VPN_SUBSCRIPTION_INDEX;
  if (openVpnFile && selection) throw new Error("vpn-for-omp: OpenVPN takes one profile, not a subscription index");
  if ((awgFile || awgBinary) && (!awgFile || !awgBinary || binary || selection || file || urlFile || openVpnFile)) {
    throw new Error("vpn-for-omp: AmneziaWG requires one private profile and its own backend");
  }
  const managed = awgFile || file || urlFile || openVpnFile || binary || selection
    ? new ManagedTunnel(awgBinary || binary || "", awgFile || file || urlFile || openVpnFile || "", awgFile || openVpnFile ? 1 : Number(selection),
      Number(proxyUrl.port), awgFile ? "awg" : openVpnFile ? "openvpn" : urlFile ? "url" : "file")
    : undefined;
  if (managed && !/^http:\/\/127\.0\.0\.1:\d+\/?$/.test(rawProxy || "")) {
    throw new Error("vpn-for-omp: managed proxy requires literal 127.0.0.1 and port");
  }
  const authFile = process.env.OMP_VPN_PROXY_AUTH_FILE;
  if (authFile && (managed || !isAbsolute(authFile))) {
    throw new Error("vpn-for-omp: proxy auth file requires external mode and absolute path");
  }
  const base = endpoint(process.env.OMP_VPN_BASE_URL);
  if ((authFile || awgFile) && base.protocol !== "https:") {
    throw new Error("vpn-for-omp: authenticated proxy mode requires HTTPS origin");
  }
  const modelId = process.env.OMP_VPN_MODEL;
  if (!modelId || /\s/.test(modelId)) throw new Error("vpn-for-omp: OMP_VPN_MODEL is required");
  if (!process.env.OMP_VPN_API_KEY?.trim()) throw new Error("vpn-for-omp: OMP_VPN_API_KEY is required");
  const contextWindow = positiveInteger("OMP_VPN_CONTEXT_WINDOW");
  const maxTokens = positiveInteger("OMP_VPN_MAX_TOKENS");
  if (maxTokens > contextWindow) throw new Error("vpn-for-omp: maxTokens exceeds contextWindow");
  const status = () => `Proxy: ${provider}/${modelId} (${managed ? "managed " + managed.status : authFile ? "external authenticated configured" : "external configured"} via ${proxy})`;

  pi.registerProvider(provider, {
    baseUrl: base.href.replace(/\/$/, ""),
    // The pinned OMP registry fingerprints untyped provider-level OpenAI APIs
    // with its own GET requests, outside this stream hook. Declare the API on
    // the static model instead: the public API supports per-model API, and
    // the provider-level endpoint probe is then not admitted.
    apiKey: "OMP_VPN_API_KEY", // OMP resolves this environment reference.
    models: [{
      id: modelId, name: modelId, api: "openai-completions", input: ["text"], reasoning: false,
      cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
      contextWindow, maxTokens,
    }],
    stream(model, context, options) {
      assertProxyAllowed();
      managed?.assertReady();
      if (model.provider !== provider || model.id !== modelId ||
          model.api !== "openai-completions" || model.transport === "pi-native") {
        throw new Error("vpn-for-omp: unexpected model or transport");
      }
      const originalFetch = options.fetch ?? globalThis.fetch;
      return streamOpenAICompletions(model as Model<"openai-completions">, context, {
        ...options,
        fetch: async (input, init) => {
          assertProxyAllowed();
          const managedProxy = managed?.proxyOption();
          if ((managed || authFile) && init && "unix" in init && init.unix) {
            throw new Error("vpn-for-omp: Unix socket bypass is not allowed");
          }
          const url = new URL(input instanceof Request ? input.url : input);
          if (url.origin !== base.origin || url.username || url.password) {
            throw new Error("vpn-for-omp: request origin not allowed");
          }
          let externalProxy;
          const transportOptions = init as (RequestInit & { tls?: { rejectUnauthorized?: boolean }; verbose?: boolean | string }) | undefined;
          if ((authFile || awgFile) && (transportOptions?.tls?.rejectUnauthorized === false || transportOptions?.verbose ||
              process.env.NODE_TLS_REJECT_UNAUTHORIZED === "0" ||
              (process.env.BUN_CONFIG_VERBOSE_FETCH && process.env.BUN_CONFIG_VERBOSE_FETCH !== "0"))) {
            throw new Error("vpn-for-omp: insecure TLS or verbose fetch is not allowed with proxy credentials");
          }
          if (authFile) {
            const auth = await readProxyAuth(authFile);
            assertProxyAllowed();
            externalProxy = {
              url: proxy, respectNoProxy: false,
              headers: { "Proxy-Authorization": "Basic " + Buffer.from(auth.username + ":" + auth.password).toString("base64") },
            };
          }
          return originalFetch(input, {
            ...init, redirect: "error", proxy: managedProxy ?? externalProxy ?? proxy,
          } as RequestInit & { proxy: string | ReturnType<ManagedTunnel["proxyOption"]> });
        },
      });
    },
  });
  pi.on("session_start", (_event, ctx) => {
    ctx.ui.setStatus("vpn-for-omp", status());
  });
  pi.on("session_shutdown", async (_event, ctx) => {
    await managed?.stop();
    ctx.ui.setStatus("vpn-for-omp", undefined);
  });
  pi.registerCommand("vpn-status", {
    description: "Show configured inference route (not a health probe)",
    handler: async (_args, ctx) => ctx.ui.notify(status(), "info"),
  });
  if (managed) {
    pi.registerCommand("vpn-start", {
      description: "Start the explicitly selected managed profile or subscription",
      handler: async (_args, ctx) => {
        try {
          assertProxyAllowed();
          await managed.start();
          ctx.ui.notify(status(), "info");
        } catch { ctx.ui.notify("vpn-for-omp: managed start failed; no inference route", "error"); }
        ctx.ui.setStatus("vpn-for-omp", status());
      },
    });
    pi.registerCommand("vpn-stop", {
      description: "Stop the owned backend child",
      handler: async (_args, ctx) => {
        try { await managed.stop(); }
        catch { ctx.ui.notify("vpn-for-omp: child stop failed; inference blocked", "error"); }
        ctx.ui.setStatus("vpn-for-omp", status());
      },
    });
  }
}
