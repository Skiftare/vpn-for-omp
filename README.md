# vpn-for-omp

A small extension for stock [oh-my-pi (OMP)](https://github.com/can1357/oh-my-pi).
Register a dedicated OpenAI-compatible provider alias and route its inference HTTP/SSE requests through a local HTTP forward proxy. No fork, launcher, system VPN routes, global fetch replacement, or bundled VPN client.

## Architecture

```
OMP vpn-for-omp/<model> -> extension -> loopback HTTP CONNECT proxy -> authorized VPN sidecar -> corporate LLM
OMP other providers, tools, browser, operating system -> existing host networking (unchanged)
```

The proxy is the VPN sidecar's entry point, not the VPN itself. Use an organization-approved proxy reachable only through an authorized user-space tunnel, with private DNS resolution on that tunnel where necessary. VLESS/Xray or sing-box can expose HTTP/SOCKS listeners without system TUN changes; this extension accepts an HTTP forward-proxy listener, including CONNECT for HTTPS. WireGuard, OpenVPN and enterprise VPN clients do not magically become HTTP proxies: a compatible user-space network adapter or approved proxy is needed. This release does not provision, start, stop, reconfigure or authenticate any VPN, and cannot prove that the configured proxy actually routes through a VPN.

## Use

Tested with the source distribution of OMP **19.8.15** (upstream commit
[022f05f](https://github.com/can1357/oh-my-pi/commit/022f05f52cfd3a3806e356b32be47909061ff249)) and Bun **1.5.0**.

Clone the extension, then load its absolute path with OMP's documented `--trusted-extension` option. Configure the endpoint and the actual model's metadata. Example POSIX shell configuration (replace all placeholders; PowerShell users can use `$env:NAME = 'value'`):

```sh
export OMP_VPN_BASE_URL=https://your-authorized-llm.example/v1
export OMP_VPN_PROXY=http://127.0.0.1:8080
export OMP_VPN_MODEL=your-model
export OMP_VPN_CONTEXT_WINDOW=8192
export OMP_VPN_MAX_TOKENS=512
# Populate OMP_VPN_API_KEY securely in this session's environment first.
omp --trusted-extension /absolute/path/vpn-for-omp/index.ts \
  --model vpn-for-omp/your-model \
  --smol vpn-for-omp/your-model --slow vpn-for-omp/your-model --plan vpn-for-omp/your-model
```

- Base URL must be HTTPS, including the API base path if needed; HTTP loopback is accepted for synthetic tests. The proxy must be a running loopback HTTP listener with an explicit non-default port. URL userinfo, query and fragment are rejected.
- The extension registers one `vpn-for-omp` provider/model with `openai-completions`, text input and no reasoning mode. Give its real positive context-window and output limits; OMP's estimated token costs are zero/unspecified here, not a statement that your service is free.
- The credential is referenced through OMP's native API-key environment resolver, `OMP_VPN_API_KEY`; no credential is embedded in the code, URL, CLI arguments, status or logs. Environment values may be inherited by tools; use an authorized key and avoid untrusted tools/extension code.
- `/vpn-status` and the session status report the configured route, **not** proxy health. Verify that the extension loaded and that the selected model is the dedicated alias before entering sensitive information. Stop or disconnect your separately managed sidecar using its own controls.

## Scope and guardrails

- Per-request proxy option; preserve OMP's transport wrapper, signal, request body, headers and streaming API. No direct retry is implemented by this extension.
- The plugin-only model does not take over a stock provider. An exact alias selector without the extension was tested against another available provider and failed rather than choosing it. Keep this alias exclusive to the extension; do not define a competing provider with the same name.
- Reject requests to unexpected origins, redirects, mismatched model/API/transport, and any non-empty `NO_PROXY` or `no_proxy`. Bun 1.5.0 was observed bypassing even the explicit proxy when NO_PROXY matched the target; the extension fails closed instead of changing process-wide environment. Do **not** globally clear your corporate bypass settings; use a compatible isolated OMP environment or wait for a transport implementation with a verified per-request bypass override.
- Native tools, browser, and other providers retain existing networking, which may independently include other proxies.
- Not a network firewall. OAuth login/refresh, roster discovery, usage, WebSocket, images, embedding, fallback/subagent/role requests and pi-native routing are not routed by this hook. Explicitly select the alias for every model role you want proxied and remove conflicting fallback settings; subagents/fallbacks can choose a different provider. The custom alias is not a stock catalog endpoint, so OMP's catalog warm-up mechanism does not prewarm it; this does not prove that no future OMP helper ever connects directly.
- Actual corporate VPN transport/private DNS and administrator authorization remain separate requirements. Do not rely on the alias for all application or system traffic.

## Local tests

No remote model, VPN connection or actual credentials.

```sh
node test/proof.mjs
bun test/proof.mjs
```

Run the Bun proof in a process without ambient proxy environment variables. Node uses the explicit HTTP-proxy fixture; Bun uses its real per-request fetch proxy. They test SSE streaming, an independent direct request, abort propagation and proxy failure.

Integration test with one isolated official source installation (not a second harness):

```sh
work=$(mktemp -d)
npm install --prefix "$work" --ignore-scripts --no-audit --no-fund --save-exact @oh-my-pi/pi-coding-agent@19.8.15
cp -R /absolute/path/vpn-for-omp "$work/plugin"
export OMP_TEST_BUN="$(command -v bun)"
export OMP_TEST_CLI="$work/node_modules/@oh-my-pi/pi-coding-agent/src/cli.ts"
node "$work/plugin/test/integration.mjs"
node "$work/plugin/test/https-alias.mjs"
node "$work/plugin/test/private-hostname.mjs"
```

The tests launch the actual OMP CLI with an empty temporary HOME/project and an explicit trusted extension, selecting a dummy loopback-only model. Auxiliary networking is restricted with --offline, no real provider keys are present, and ordinary HTTP proxies point at a closed loopback port. TLS test generates a local CA and server certificate with OpenSSL; that CA is trusted only in the test child process. TLS verification stays enabled. No generated keys are included in this repository.

Verified on Node 24.24.0, Bun 1.5.0 and actual OMP 19.8.15:
- Node and Bun: SSE streaming + direct independent request, abort, and proxy outage (3/3 each).
- Stock OMP CLI: exactly one proxied model POST; both NO_PROXY guards; proxy outage; another available provider remains direct while the alias extension is loaded; missing extension alias cannot select alternate; missing key reference produces no model request (7/7).
- Stock OMP CLI: HTTPS/SSE over CONNECT with local CA, rejected without CA and no model POST, missing exact alias with available alternate cannot fall back (3/3).

HTTPS/CONNECT and alias behavior are tested with synthetic loopback only. A synthetic private hostname, `corp-lab.invalid`, is forwarded by CONNECT and mapped locally by the proxy; TLS SNI/SAN is validated. Direct model POST was absent, but syscall-level DNS audit was blocked by the environment. Actual corporate tunnel and private DNS remain untested.

References: [provider extension API](https://github.com/can1357/oh-my-pi/blob/022f05f52cfd3a3806e356b32be47909061ff249/packages/coding-agent/src/extensibility/extensions/types.ts#L2601-L2620), [provider dispatch](https://github.com/can1357/oh-my-pi/blob/022f05f52cfd3a3806e356b32be47909061ff249/packages/ai/src/stream.ts#L595-L614), [explicit model resolution](https://github.com/can1357/oh-my-pi/blob/022f05f52cfd3a3806e356b32be47909061ff249/packages/coding-agent/src/sdk.ts#L4160-L4190), [connection warmup](https://github.com/can1357/oh-my-pi/blob/022f05f52cfd3a3806e356b32be47909061ff249/packages/ai/src/providers/connection-prewarm.ts#L16-L43). The stock OMP upstream is MIT licensed; no upstream implementation is vendored here.
