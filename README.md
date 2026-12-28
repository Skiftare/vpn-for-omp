# vpn-for-omp

A small extension for stock [oh-my-pi (OMP)](https://github.com/can1357/oh-my-pi).
Route one existing OpenAI-compatible provider's inference HTTP/SSE requests through a local HTTP forward proxy. No fork, launcher, system VPN routes, global fetch replacement, or bundled VPN client.

## Architecture

```
OMP selected provider inference -> extension -> loopback HTTP CONNECT proxy -> authorized VPN sidecar -> corporate LLM
OMP other providers, tools, browser, operating system -> existing host networking (unchanged)
```

The proxy is the VPN sidecar's entry point, not the VPN itself. Use an organization-approved proxy reachable only through an authorized user-space tunnel, with private DNS resolution on that tunnel where necessary. VLESS/Xray or sing-box can expose HTTP/SOCKS listeners without system TUN changes; this extension currently accepts an HTTP forward-proxy listener, including CONNECT for HTTPS. WireGuard, OpenVPN and enterprise VPN clients do not magically become HTTP proxies: a compatible user-space network adapter or approved proxy is needed. This release does not provision, start, stop, reconfigure or authenticate any VPN, and cannot prove that the configured proxy actually routes through a VPN.

## Use

Tested with the source distribution of OMP **19.8.15** (upstream commit
[022f05f](https://github.com/can1357/oh-my-pi/commit/022f05f52cfd3a3806e356b32be47909061ff249)) and Bun **1.5.0**.

Configure your normal existing OMP provider and model using OMP's own settings. The model must use the `openai-completions` API and direct HTTP/SSE transport, not `pi-native`. This extension only takes over the provider's streaming adapter; it does not duplicate its models or manage credentials.

Clone the extension, then load the absolute path with OMP's documented `--trusted-extension` option. Example using placeholders in a POSIX shell:

```sh
export OMP_VPN_PROVIDER=your-existing-provider
export OMP_VPN_ORIGIN=https://your-authorized-llm.example
export OMP_VPN_PROXY=http://127.0.0.1:8080
omp --trusted-extension /absolute/path/vpn-for-omp/index.ts --model your-existing-provider/your-model
```

Use the origin only, without /v1, userinfo, query or fragment. The HTTP proxy must be a running loopback listener with a non-default explicit port, with no credentials in the URL. The corporate origin must be HTTPS (HTTP loopback is allowed for the synthetic tests).

`/vpn-status` and the session status report the configured route, **not** proxy health. Check the extension loaded successfully before entering any sensitive information. Stop or disconnect your separately managed sidecar using its own controls.

## Scope and guardrails

- Per-request proxy option; preserve OMP's transport wrapper, signal, request body, headers and streaming API. No direct retry is implemented by this extension.
- Reject requests to unexpected origins, redirects, unsupported APIs that reach the hook, and any non-empty `NO_PROXY` or `no_proxy`. Bun 1.5.0 was observed bypassing even the explicit proxy when NO_PROXY matched the target; the extension fails closed instead of changing process-wide environment. Do **not** globally clear your corporate bypass settings. Use a compatible isolated OMP environment or wait for a transport implementation with a verified per-request bypass override.
- Credentials stay in OMP or the independently configured sidecar, never in the extension config. No model content is logged by the extension.
- Other network paths (OAuth login/refresh, roster discovery, usage, WebSocket, images, embedding, subagent/model fallback and pi-native routing) are **not** claimed covered. Configure the selected provider without such routes or fallback; do not rely on this plugin as a network firewall. Native tools and browser retain existing networking, which may independently include other proxies.
- If OMP fails to load the extension, the inbound provider hook is not installed. This is not a universal fail-closed safeguard covering startup/load failures. Do not send sensitive requests until the configuration and route are verified against a known endpoint. Corporate network authorization and data handling policy remain required.

## Local tests

No remote model, VPN connection or real credentials.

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
OMP_TEST_BUN="$(command -v bun)" \
OMP_TEST_CLI="$work/node_modules/@oh-my-pi/pi-coding-agent/src/cli.ts" \
node "$work/plugin/test/integration.mjs"
```

The test launches the actual OMP CLI with an empty temporary HOME/project and an explicit trusted fixture extension, selecting a dummy loopback-only model. Auxiliary networking is restricted with --offline, no real provider keys are present, and ordinary HTTP proxies point at a closed loopback port. Its local synthetic server rejects all direct model POSTs.

Verified locally on Node 24.24.0, Bun 1.5.0 and actual OMP 19.8.15:
- Node and real Bun fixtures: SSE streaming + direct independent request, abort closes both directions, proxy outage causes no direct model request.
- Stock OMP CLI returned `Local proof.`, with exactly one proxied model POST.
- Stock OMP CLI rejects both `NO_PROXY` and `no_proxy` before inference, without direct POST.
- Stock OMP CLI with stopped proxy fails without a direct POST.

The integration uses synthetic HTTP over loopback. HTTPS CONNECT/TLS and actual corporate VPN/private DNS are not yet exercised by the tests.

References: [provider extension API](https://github.com/can1357/oh-my-pi/blob/022f05f52cfd3a3806e356b32be47909061ff249/packages/coding-agent/src/extensibility/extensions/types.ts#L2601-L2620), [provider dispatch](https://github.com/can1357/oh-my-pi/blob/022f05f52cfd3a3806e356b32be47909061ff249/packages/ai/src/stream.ts#L595-L614). The stock OMP upstream is MIT licensed; no upstream implementation is vendored here.
