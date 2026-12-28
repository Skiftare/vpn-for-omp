import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";
export default function alternate(pi: ExtensionAPI) {
  pi.registerProvider("alternate", {
    baseUrl: process.env.OMP_VPN_ALT_BASE_URL,
    // A known static fixture model, not an engine discovery target. Use a
    // separate dummy key so its intended direct inference is distinguishable.
    apiKey: "synthetic-alternate-only",
    models: [{
      id: "synthetic", name: "Synthetic alternate", api: "openai-completions",
      input: ["text"], reasoning: false,
      cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
      contextWindow: 8192, maxTokens: 512,
    }],
  });
}
