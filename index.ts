import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";
import type { Model } from "@oh-my-pi/pi-ai";
import { streamOpenAICompletions } from "@oh-my-pi/pi-ai/providers/openai-completions";

function endpoint(value: string | undefined, loopbackOnly = false): string {
  const url = new URL(value ?? "");
  const loopback = url.hostname === "127.0.0.1" && url.protocol === "http:";
  if (url.username || url.password || url.search || url.hash || url.pathname !== "/" ||
      (loopbackOnly ? !loopback || !url.port : !loopback && url.protocol !== "https:")) {
    throw new Error("vpn-for-omp: invalid endpoint");
  }
  return url.origin;
}

function assertProxyAllowed() {
  // Bun NO_PROXY can bypass even an explicit proxy option. Reject rather
  // than modifying process env or risking a direct model connection.
  if (process.env.NO_PROXY?.trim() || process.env.no_proxy?.trim()) {
    throw new Error("vpn-for-omp: NO_PROXY is set; refusing unverified proxy bypass");
  }
}

export default function vpnForOmp(pi: ExtensionAPI) {
  const provider = process.env.OMP_VPN_PROVIDER;
  if (!provider || !/^[a-z0-9][a-z0-9-]*$/.test(provider)) {
    throw new Error("vpn-for-omp: OMP_VPN_PROVIDER is required");
  }
  const proxy = endpoint(process.env.OMP_VPN_PROXY, true);
  const origin = endpoint(process.env.OMP_VPN_ORIGIN);
  const status = `Proxy: ${provider} (OpenAI-compatible HTTP/SSE; ${proxy})`;

  pi.registerProvider(provider, {
    stream(model, context, options) {
      assertProxyAllowed();
      if (model.api !== "openai-completions" || model.transport === "pi-native") {
        throw new Error("vpn-for-omp: unsupported model transport");
      }
      const originalFetch = options.fetch ?? globalThis.fetch;
      return streamOpenAICompletions(model as Model<"openai-completions">, context, {
        ...options,
        fetch: (input, init) => {
          assertProxyAllowed();
          const url = new URL(input instanceof Request ? input.url : input);
          if (url.origin !== origin || url.username || url.password) {
            throw new Error("vpn-for-omp: request origin not allowed");
          }
          return originalFetch(input, {
            ...init, redirect: "error", proxy,
          } as RequestInit & { proxy: string });
        },
      });
    },
  });
  pi.on("session_start", (_event, ctx) => {
    ctx.ui.setStatus("vpn-for-omp", status);
  });
  pi.on("session_shutdown", (_event, ctx) => {
    ctx.ui.setStatus("vpn-for-omp", undefined);
  });
  pi.registerCommand("vpn-status", {
    description: "Show configured inference route (not a health probe)",
    handler: async (_args, ctx) => ctx.ui.notify(status, "info"),
  });
}
