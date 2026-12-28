import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";
export default function alternate(pi: ExtensionAPI) {
  pi.registerProvider("alternate", {
    baseUrl: process.env.OMP_VPN_ALT_BASE_URL,
    api: "openai-completions",
    apiKey: "synthetic-only",
    models: [{
      id: "synthetic", name: "Synthetic alternate",
      input: ["text"], reasoning: false,
      cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
      contextWindow: 8192, maxTokens: 512,
    }],
  });
}
