import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";
import vpnForOmp from "../index";

export default function fixture(pi: ExtensionAPI) {
  pi.registerProvider("vomp-proof", {
    baseUrl: process.env.OMP_VPN_ORIGIN + "/v1",
    api: "openai-completions",
    apiKey: "synthetic-only",
    models: [{
      id: "synthetic", name: "Synthetic loopback proof",
      input: ["text"], reasoning: false,
      cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
      contextWindow: 8192, maxTokens: 512,
    }],
  });
  vpnForOmp(pi);
}
