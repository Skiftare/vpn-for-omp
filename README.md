# vpn-for-omp

A small extension for stock [oh-my-pi (OMP)](https://github.com/can1357/oh-my-pi).
Register a dedicated OpenAI-compatible provider alias and route its inference HTTP/SSE requests through a local HTTP forward proxy. No fork, launcher, system VPN routes, global fetch replacement, or bundled VPN client. Own code and tests are TypeScript; no added runtime dependencies.

## Architecture

```
OMP vpn-for-omp/<model> -> extension -> loopback HTTP CONNECT proxy -> authorized VPN sidecar -> corporate LLM
OMP other providers, tools, browser, operating system -> existing host networking (unchanged)
```

The proxy is the VPN sidecar's entry point, not the VPN itself. Use an organization-approved proxy reachable only through an authorized user-space tunnel, with private DNS resolution on that tunnel where necessary. VLESS/Xray or sing-box can expose HTTP/SOCKS listeners without system TUN changes; this extension accepts an HTTP forward-proxy listener, including CONNECT for HTTPS. WireGuard, OpenVPN and enterprise VPN clients do not magically become HTTP proxies: a compatible user-space network adapter or approved proxy is needed. External-proxy mode does not start or configure a VPN. Optional managed mode below starts only a trusted, already installed sing-box user-space process with one explicitly selected outbound. An optional managed AmneziaWG backend uses the same explicit per-provider route and lifecycle. No mode can prove that a corporate tunnel is authorized.

## Use

Tested with the source distribution of OMP **19.8.15** (upstream commit
[022f05f](https://github.com/can1357/oh-my-pi/commit/022f05f52cfd3a3806e356b32be47909061ff249)) and Bun **1.5.0**.

Clone and review the trusted checkout. Install it once using OMP's ordinary local plugin manager:

```sh
omp plugin install /absolute/path/vpn-for-omp
omp plugin list
```

OMP 19.8.15 links a local plugin checkout into its user plugin directory and enables it for following sessions; it does not copy the checkout. Keep that directory private/trusted, and review updates before loading them. The package is private and is not published to npm. Configure the endpoint and model metadata before starting OMP. Example POSIX shell configuration (replace all placeholders; PowerShell users can use `$env:NAME = 'value'`):

```sh
export OMP_VPN_BASE_URL=https://your-authorized-llm.example/v1
export OMP_VPN_PROXY=http://127.0.0.1:8080
export OMP_VPN_MODEL=your-model
export OMP_VPN_CONTEXT_WINDOW=8192
export OMP_VPN_MAX_TOKENS=512
# Populate OMP_VPN_API_KEY securely in this session's environment first.
omp --model vpn-for-omp/your-model \
  --smol vpn-for-omp/your-model --slow vpn-for-omp/your-model --plan vpn-for-omp/your-model
```

To disable the installed plugin, use `omp plugin disable vpn-for-omp`; to re-enable, `omp plugin enable vpn-for-omp`; to remove the link, `omp plugin uninstall vpn-for-omp`. If you prefer a one-off exact extension allowlist instead of an installed plugin, use OMP's documented `--trusted-extension /absolute/path/vpn-for-omp/index.ts` option with the same model settings.

- Base URL must be HTTPS, including the API base path if needed; HTTP loopback is accepted for synthetic tests. The proxy must be a running loopback HTTP listener with an explicit non-default port. URL userinfo, query and fragment are rejected.
- The extension registers one `vpn-for-omp` provider/model with `openai-completions`, text input and no reasoning mode. Give its real positive context-window and output limits; OMP's estimated token costs are zero/unspecified here, not a statement that your service is free.
- The credential is referenced through OMP's native API-key environment resolver, `OMP_VPN_API_KEY`; no credential is embedded in the code, URL, CLI arguments, status or logs. Environment values may be inherited by tools; use an authorized key and avoid untrusted tools/extension code.
- `/vpn-status` and the session status report the configured route, **not** proxy health. Verify that the extension loaded and that the selected model is the dedicated alias before entering sensitive information. Stop or disconnect your separately managed sidecar using its own controls, or use the commands below for opt-in managed mode.

## External authenticated HTTP proxy (including an authorized AmneziaWG sidecar)

For an already running trusted local HTTP CONNECT proxy that requires Basic authentication, optionally set `OMP_VPN_PROXY_AUTH_FILE` to an absolute path of a private JSON file with exactly `username` and `password` string fields. The file must be regular (not a symlink), at most 8 KiB, owner-only on Unix; on Windows restrict its ACL to your user yourself. Use strong credentials containing printable non-space ASCII, no colon in the username. Do not put credentials in the proxy URL, environment value, command-line argument, logs or Git. The file is read only for an inference request; Basic credentials are added only to the per-request proxy header, never the model's Authorization header. An HTTPS model origin is required. Invalid files, nonempty NO_PROXY, disabled TLS verification, verbose fetch and combinations with managed mode fail closed. There is no attempt to start, configure, identify or certify an external VPN process.

AmneziaVPN is an application and its `.vpn`/`vpn://` exports are not an AmneziaWG wire protocol. Request the **protocol-specific, guest-only `.conf`** from an authorized administrator. Do not import full-access keys, remove AWG obfuscation parameters, or treat a plain WireGuard endpoint as AWG. Official AmneziaVPN Local Proxy is available for Premium desktop accounts (Windows/macOS/Linux), not self-hosted or Free; it cannot be enabled together with system VPN. Its compatibility as an HTTP CONNECT endpoint is not verified here. See [official export formats](https://docs.amnezia.org/documentation/supported-configuration-formats/), [AWG versions](https://docs.amnezia.org/documentation/amnezia-wg/), and [Local Proxy mode](https://docs.amnezia.org/documentation/instructions/local-proxy/).

An optional third-party user-space backend is [awg-wireproxy v2.1.0](https://github.com/bropines/awg-wireproxy/tree/02588433b6328171b594d76f3f16bd3404258a83), ISC-licensed and using the official amneziawg-go v3.1 core. Its upstream supports an authenticated `[http]` listener and private DNS through the virtual network stack. Installation/operation are the administrator's responsibility, not this extension's; review and trust the backend independently. The source supports routing nonmatching `TunnelDomains` directly, so **omit `TunnelDomains` entirely** (all destinations passed to this proxy then use the tunnel), configure explicit tunnel DNS, and expose only a loopback authenticated HTTP listener. Do not add host-routing modes, server tunnels, system proxies, other listeners, web admin mode, or shell hooks to a production client. Configure `OMP_VPN_PROXY` to that exact local address and port and supply the matching private auth file. The plugin cannot enforce the external process's configuration, network policy or DNS, and external authentication is not process identity proof. No AWG binary or configuration parser is included here.

The release archive checksum was verified against its GitHub asset digest and release checksum manifest. The initial local environment blocked the backend at startup (`operation not permitted`). A subsequent [one-off GitHub Actions run](https://github.com/Skiftare/vpn-for-omp/actions/runs/52236782059) successfully built awg-wireproxy from the pinned source and exercised two entirely synthetic, loopback-only AWG peers inside an isolated network namespace. The actual stock OMP sent an HTTPS/SSE model request through the AWG virtual peer; missing/wrong Basic credentials were rejected, the origin did not receive proxy credentials, the virtual service had no host route, and peer outage did not fall back to direct inference. See the [CI fixture](https://github.com/Skiftare/vpn-for-omp/tree/ci/awg-loopback). This verifies that the **externally managed, third-party user-space backend works with the plugin in this lab**, not native Amnezia import, arbitrary AWG profiles, real remote/server connectivity, or a corporate deployment. Hysteria support in managed mode is **Hysteria2**; [Hysteria 1 is a different, incompatible protocol](https://v2.hysteria.network/docs/misc/2-vs-1/) and is not imported.

## Optional managed AmneziaWG (protocol-specific guest profile)

Instead of starting the third-party backend separately, on Linux or macOS you can opt in to the managed user-space mode below (Linux is the tested platform). Install and review the trusted `wireproxy` executable yourself; this extension targets [awg-wireproxy v2.1.0](https://github.com/bropines/awg-wireproxy/tree/02588433b6328171b594d76f3f16bd3404258a83), not arbitrary programs named wireproxy. Keep the existing HTTPS model/alias/loopback settings, and set:

```sh
export OMP_VPN_AWG_BINARY=/absolute/path/wireproxy
export OMP_VPN_AWG_FILE=/absolute/path/private-amneziawg.conf
```

Use `/vpn-start` to read the selected owner-private regular file (Unix 0600), validate it and start exactly one owned backend; `/vpn-stop` and session shutdown stop it. Do not combine with sing-box, subscription selection, OpenVPN, or external proxy authentication variables. The private config is serialized only in memory and provided through POSIX `/dev/stdin` for `-n` config check and `-s` foreground run, with no generated credential file, command-line secret, inherited model key, admin web panel, global networking, downloads or OS TUN/route changes. A per-start random password authenticates the generated loopback HTTP CONNECT listener. Windows managed mode is intentionally unavailable until a private backend configuration transport is verified; the external authenticated proxy mode above works independently of this limitation.

Supported profile subset: exactly one `[Interface]` and one `[Peer]` (no other sections, duplicate or unknown fields). Required interface fields are `PrivateKey`, host-prefix `Address` (`/32` or `/128`), explicit IP `DNS` and at least one AWG field. Peer requires `PublicKey`, one `Endpoint` with port, and explicit `AllowedIPs`; optional `PresharedKey` and `PersistentKeepalive`. Optional `MTU` and documented AWG fields `Jc`, `Jmin`, `Jmax`, `S1`–`S4`, `H1`–`H4`, `I1`–`I5`, `HeaderProtectionKey`, `ContentPaddingAddition`, `RekeyAfterTime`, `RekeyTimeout`, `RejectAfterTime`, `KeepaliveTimeout`, `MaxHandshakeAttempts`, `RandomTrailers`, `DisableCookies` are preserved (native `on`/`off` booleans are normalized to the backend's `true`/`false`). If `Jc` is present the pinned backend requires 1–128 and both `Jmin`/`Jmax` must be explicit; paired junk sizes must be ordered and no larger than 1280. The existing backend implements/validates the protocol; the extension does not implement cryptography or silently discard unknown parameters. Full-line comments are accepted; no inline comments, shell hooks, environment interpolation, extra listeners such as `ListenPort`, routing directives, `TunnelDomains`, imported config files, `.vpn` or `vpn://` profiles. Do not delete necessary security or protocol options to force an incompatible profile through the parser.

The local model alias stays blocked until the backend passes config check and exposes an authentication challenge. This is readiness, not proof of an authorized remote connection; private DNS and allowed IPs must be configured by your organization. See [AWG parameter documentation](https://docs.amnezia.org/documentation/amnezia-wg/). The real backend config check accepts AWG2-style and AWG3.1-style synthetic profiles through stdin; [Managed runtime verification passed](https://github.com/Skiftare/vpn-for-omp/actions/runs/52238744669) with the actual OMP command handler and two synthetic AWG peers on Linux; the backend ran from stdin, the virtual HTTPS/SSE service was reached only through the tunnel, peer outage did not reach the origin, and the owned child stopped. [Reproduction fixture](https://github.com/Skiftare/vpn-for-omp/tree/ci/awg-loopback). Windows managed AWG remains unavailable; no actual corporate or public VPN server is used.

## Optional managed sing-box, subscriptions and OpenVPN

Keep the same model/alias settings above. Install a trusted sing-box binary yourself. Select exactly one authorized source: a local saved plain/base64 list, a private local file containing its HTTPS subscription URL, or a supported private OpenVPN profile (below). Specify the absolute source file and binary; for a subscription list also specify the explicit 1-based position of the desired non-empty line. Never paste secrets into a chat, a CLI argument or a Git repository.

```sh
export OMP_VPN_SING_BOX=/absolute/path/sing-box
export OMP_VPN_SUBSCRIPTION_FILE=/absolute/private/subscription.txt
export OMP_VPN_SUBSCRIPTION_INDEX=1
# OMP_VPN_PROXY stays http://127.0.0.1:<chosen-unused-port>
# Launch stock OMP with its alias as above, then:
# /vpn-start
# /vpn-status
# /vpn-stop
```

For a remote subscription, use the same binary and index, but replace the list-file variable with:
```sh
export OMP_VPN_SUBSCRIPTION_URL_FILE=/absolute/private/subscription-url.txt
```
Write only the authorized HTTPS subscription URL into that file using a trusted local editor. URL query tokens stay in the file; do not put the URL itself in your environment, command or repository. On POSIX, the URL file must be owned by the current user without group/other permissions (e.g. mode 0600); on Windows, restrict its ACL to your user. The source variables are mutually exclusive, including OpenVPN below.

Managed settings require one source file and binary; a subscription also requires its index. An OpenVPN profile is a single endpoint and rejects a subscription index. Without them, the existing external-proxy mode is unchanged. Managed inference refuses to start until the child is ready. The extension generates a strict configuration with a single literal IPv4 loopback HTTP inbound (127.0.0.1 only), a fresh random proxy password on each start and a single selected VPN outbound or internal-stack endpoint (no direct fallback, no TUN/system proxy/routing changes). It supplies the proxy password only in the backend config via stdin and Bun’s per-request proxy authentication header, not in URL, model headers, arguments, environment variables, status or logs. Other local clients do not receive this random credential. It supplies the config to official sing-box through `check -c stdin` and `run -c stdin`, silences backend output, never passes the OMP API key to the child, and stops only the child it owns. It does not auto-download a backend, auto-start, periodically refresh, select a different node, request elevation, or install a service. With URL-file mode, only an explicit `/vpn-start` performs one bootstrap GET; stop/start refreshes the selected subscription, and `/vpn-stop` aborts a pending fetch. The URL file is capped at 8 KiB; the response is capped at 1 MiB (including streamed body) and 10 seconds. Only HTTPS with certificate validation is accepted; redirects, URL userinfo, fragments, TLS-disable or verbose-fetch settings are rejected, and raw network/URL errors are replaced with a fixed message. List contents are parsed, never fetched as further subscription URLs.

This bootstrap request uses existing host networking and any pre-existing host proxy settings, not the managed model alias/its proxy credentials. The model path remains blocked before the owned proxy starts and all later model inference uses its configured proxy. No application-wide or OS-wide routing/proxy changes are made.

The readiness check verifies the owned child is alive and its chosen loopback port rejects an unauthenticated CONNECT with HTTP 407. The random local proxy credential prevents unrelated clients from accidentally using the tunnel. This is **not** an authenticated egress or process-identity proof against malicious local software, which can still simulate a listener; trust the local machine and binary. Use a trusted local machine, an unused port, a genuine installed sing-box binary, and verify the actual authorized tunnel before submitting sensitive prompts. The subscription file contains secrets; keep its permissions private. The reader rejects symbolic links and non-regular or oversized files and bounds reads even if the file grows. Abnormal process termination can bypass normal session cleanup.

### Supported and planned formats

- Local plain/base64 URI lists: VLESS with TLS or Reality, VMess v2 base64 JSON using AEAD and TLS, and `hysteria2://` / `hy2://` authenticated TLS (including salamander). TCP, WebSocket and gRPC are supported where represented by the checked subset; unsupported transport/security options, duplicate parameters, insecure TLS, certificate pin options not yet implemented, and unknown nonempty fields are rejected, not silently weakened. Old Hysteria v1 and uncommon sharing extensions are not yet imported.
- HTTPS URL subscriptions: opt in through a private local URL file as above. Explicit start/stop only; no automated refresh, no redirects, no nested subscription following.
- Amnezia: [Amnezia app formats](https://docs.amnezia.org/documentation/supported-configuration-formats/) such as `vpn://` / `.vpn` are not just VLESS links; exported compatible VLESS links may work with the above subset. AmneziaWG is distinct from standard WireGuard, and its own client typically uses a TUN interface. An approved external loopback HTTP proxy works today; dedicated isolated AWG backend/importer is not yet implemented.
- OpenVPN: a strict, opt-in cert-only inline `.ovpn` subset uses the same sing-box 1.14+ internal endpoint. See the exact supported directives below; arbitrary OpenVPN configurations, credential prompts, scripts, external file references and OS-interface modes are deliberately not imported.

Only the VPN server's bootstrap hostname may be resolved through host DNS; the destination hostname is passed through the CONNECT/proxy path. Corporate private DNS/routing must be configured by the authorized VPN operator.

### OpenVPN cert-only profile subset

Keep the normal alias/model/proxy configuration and trusted sing-box 1.14.11 executable. Instead of the subscription source variables and index, configure one owner-private local profile:

```sh
export OMP_VPN_OPENVPN_FILE=/absolute/private/client.ovpn
export OMP_VPN_SING_BOX=/absolute/path/sing-box
# Do not set OMP_VPN_SUBSCRIPTION_FILE, OMP_VPN_SUBSCRIPTION_URL_FILE or OMP_VPN_SUBSCRIPTION_INDEX.
# Launch OMP with the alias as above, then /vpn-start and /vpn-stop.
```

The `.ovpn` file is never executed. It is parsed into a fixed sing-box `openvpn-client` **internal network stack** (`system:false`) configuration; no OS TUN, routing table or system proxy changes. The file must have Unix owner-only permissions (e.g. 0600; use a private ACL on Windows), and embedded private keys are passed via child stdin only. A single supported server, one authenticated loopback listener, and no direct outbound/fallback are generated. VPN-server hostname resolution uses the bootstrap resolver; the model destination is resolved through the endpoint's server-pushed VPN DNS, not a local fallback. This intentionally fails if the required tunnel/DNS is unavailable.

Required directives (single occurrence, plain unquoted tokens; standalone comments allowed):

```conf
client
dev tun
proto udp
remote 127.0.0.1 1194
remote-cert-tls server
verify-x509-name exact-server-common-name name
# Inline <ca>, <cert> and <key> PEM blocks are also required.
```

- UDP or TCP (`proto udp`, `tcp` or `tcp-client`), one `remote` host and numeric port (optional matching per-remote proto). One unencrypted inline client private key, one matching client leaf certificate, and inline CA certificate(s). CA and client certificate roles are checked.
- Explicit exact common-name verification and server certificate purpose are mandatory. TLS minimum 1.2 (or 1.3), preferred certificate profile, AEAD data ciphers AES-128/256-GCM or CHACHA20-POLY1305, authentication digest SHA256/384/512 and no compression. Secure defaults apply when optional directives are omitted.
- Optional recognized settings: `tls-version-min`, `tls-cert-profile preferred`, `data-ciphers`, `auth` (only the secure choices above), `allow-compression no`, UDP `explicit-exit-notify 0..3`, one inline `<tls-crypt>` or `<tls-auth>` (latter requires `key-direction 0` or `1`). These are mapped to endpoint fields, not silently discarded.
- Compatibility-only no-ops accepted: `nobind`, `persist-key`, `persist-tun`, `pull`, `tls-client`, `resolv-retry infinite`, `verb 0..5`; the user-space stack manages its own sockets/lifecycle and logging remains disabled. Everything else is rejected, including scripts/hooks/plugins, external cert/key/profile paths, auth-user-pass (any form), encrypted key prompts, static-key mode, compression, legacy ciphers, route overrides and unknown security options. Do not remove required security directives to force an incompatible profile through the parser; use an approved external loopback proxy or request a compatible profile from your administrator.

Primary schemas: [OpenVPN client endpoint](https://sing-box.sagernet.org/en/docs/configuration/endpoint/openvpn-client/), [VPN DNS server](https://sing-box.sagernet.org/en/docs/configuration/dns/server/openvpn/) and [route resolve action](https://sing-box.sagernet.org/en/docs/configuration/route/rule_action/#resolve). A real corporate OpenVPN handshake is not yet verified.

## Scope and guardrails

- Per-request proxy option; preserve OMP's transport wrapper, signal, request body, headers and streaming API. No direct retry is implemented by this extension.
- The plugin-only model does not take over a stock provider. An exact alias selector without the extension was tested against another available provider and failed rather than choosing it. Keep this alias exclusive to the extension; do not define a competing provider with the same name.
- Reject requests to unexpected origins, redirects, mismatched model/API/transport, and any non-empty `NO_PROXY` or `no_proxy`. Bun 1.5.0 was observed bypassing even the explicit proxy when NO_PROXY matched the target; the extension fails closed instead of changing process-wide environment. Do **not** globally clear your corporate bypass settings; use a compatible isolated OMP environment or wait for a transport implementation with a verified per-request bypass override.
- Native tools, browser, and other providers retain existing networking, which may independently include other proxies.
- OMP 19.8.15 security boundary: declare `api: "openai-completions"` on the static model, **not** at provider level. A provider-level API caused OMP's separate engine-fingerprint discovery to issue direct GETs carrying the model bearer outside the stream hook in a synthetic regression. Per-model API is a supported registration field and does not admit that fingerprint probe in the pinned OMP source. Keep the stream origin and NO_PROXY guards; do not reintroduce a provider-level API or register the same alias elsewhere. Review endpoint discovery behavior before upgrading OMP.
- Not a network firewall. OAuth login/refresh, other roster/usage helpers, WebSocket, images, embedding, fallback/subagent/role requests and pi-native routing are not routed by this hook. Explicitly select the alias for every model role you want proxied and remove conflicting fallback settings; subagents/fallbacks can choose a different provider. The custom alias is not a stock catalog endpoint, and the known engine fingerprint is suppressed as above; this does not prove that other or future OMP helpers cannot connect directly.
- Actual corporate VPN transport/private DNS and administrator authorization remain separate requirements. Do not rely on the alias for all application or system traffic.

## Local tests

No remote model, VPN connection or actual credentials.

```sh
bun run test
node test/proof.ts
```

The standalone proof respawns only its own test process without ambient proxy environment variables, so production environment and system settings are unchanged. Node uses the explicit HTTP-proxy fixture; Bun uses its real per-request fetch proxy. They test SSE streaming, an independent direct request, abort propagation and proxy failure.

Integration test with one isolated official source installation (not a second harness):

```sh
work=$(mktemp -d)
npm install --prefix "$work" --ignore-scripts --no-audit --no-fund --save-exact @oh-my-pi/pi-coding-agent@19.8.15
cp -R /absolute/path/vpn-for-omp "$work/plugin"
export OMP_TEST_BUN="$(command -v bun)"
export OMP_TEST_CLI="$work/node_modules/@oh-my-pi/pi-coding-agent/src/cli.ts"
# Optional: verified, installed sing-box 1.14.11 executable
# export OMP_TEST_SING_BOX=/absolute/path/sing-box
# Optional: verified, installed awg-wireproxy 2.1.0 executable (POSIX config check only)
# export OMP_TEST_AWG=/absolute/path/wireproxy
cd "$work/plugin"
bun run test
bun run test:integration
# Alternatively, Node 24 native TypeScript supports each integration script:
node test/integration.ts
node test/https-alias.ts
node test/private-hostname.ts
```

The tests launch the actual OMP CLI with an empty temporary HOME/project and an explicit trusted extension, selecting a dummy loopback-only model. Auxiliary networking is restricted with --offline, no real provider keys are present, and ordinary HTTP proxies point at a closed loopback port. TLS test generates a local CA and server certificate with OpenSSL; that CA is trusted only in the test child process. TLS verification stays enabled. No generated keys are included in this repository.

The stock plugin lifecycle regression passed on Linux ([candidate CI](https://github.com/Skiftare/vpn-for-omp/actions/runs/52266628815), [main CI](https://github.com/Skiftare/vpn-for-omp/actions/runs/52267456367)) with an independent temporary checkout and empty HOME: `omp plugin install`, `plugin list`, ordinary CLI/SSE inference without a manual extension path, real RPC command discovery and invocation, and disable/uninstall.

[Windows native plugin installation passed](https://github.com/Skiftare/vpn-for-omp/actions/runs/52268368704) on Windows Server 2022 x64 with the same pinned source-distribution OMP 19.8.15 and Bun 1.5.0. The [exact test-only fixture](https://github.com/Skiftare/vpn-for-omp/tree/2efca4ef7ad1315f60aeb49f536c857daf11ff45) used a disposable HOME/USERPROFILE and independent checkout; it verified that OMP's local plugin link stayed inside temporary HOME and resolved to that checkout, that automatic loading sent a real HTTPS/SSE request through authenticated CONNECT without manual extension flags, and that wrong proxy credentials produced zero model-origin requests. Disabling removed the alias, uninstalling removed the link while preserving the original checkout, and neither case fell back to direct inference. No real VPN or corporate credentials, system routing changes or additional elevation were used. This is a Windows Server 2022 source-distribution test, not a live Windows 10/11 desktop, compiled OMP executable, managed Windows AWG or Windows RPC slash-command test.

Verified with Node 24.24.0 native TS stripping, Bun 1.5.0, actual OMP 19.8.15 and official sing-box 1.14.11 (release hash verified):
- Node and Bun: SSE streaming + direct independent request, abort, and proxy outage (3/3 each).
- Stock OMP CLI: exactly one proxied model POST; both NO_PROXY guards; proxy outage; another available provider remains direct while the alias extension is loaded; missing extension alias cannot select alternate; missing key reference produces no model request; configured managed alias refuses inference before explicit start; managed mode rejects alternate textual loopback addresses; configured URL alias waits for explicit start and two sources are rejected; OpenVPN alias also waits for explicit start, rejects subscription index and conflicting source (11/11 with OMP_TEST_SING_BOX).
- Stock OMP CLI: HTTPS/SSE over CONNECT with local CA, rejected without CA and no model POST, missing exact alias with available alternate cannot fall back (3/3); optional private-file external Basic authentication, missing/wrong credential refusal, and invalid/private-file/conflicting-mode and TLS/verbose guards also pass against a synthetic HTTPS/CONNECT server.

Managed tests (5 passed, 1 explicit real-listener skip): local plaintext/base64 selection, rejected insecure/unsupported and non-scalar VMess inputs, bound regular-file reads; real sing-box accepts four synthetic VLESS TLS / Reality, VMess TLS WebSocket and Hysteria2 configs through stdin; a labelled synthetic stand-in process verifies stdin, absence of the OMP API key, readiness, occupied-port refusal, child cleanup and rotated random authentication. Fresh real Bun processes correctly pass the Basic auth only to local HTTPS CONNECT, while missing/wrong auth receive 407 at the proxy and cannot reach the local CA-verified origin. The origin does not receive Proxy-Authorization. The original cloud environment denied netlink access ("create netlink socket: operation not permitted"), so the standard suite retains the explicit opt-in real-listener skip (`OMP_TEST_SING_BOX_RUN=1`). The separate real managed loopback lab below passed. The commands `bun run test` and `bun run test:integration` also passed in the [regression run](https://github.com/Skiftare/vpn-for-omp/actions/runs/52249778912).
- URL subscription suite: real Bun uses an isolated localhost HTTPS test CA; explicit GET and selected-profile start via a synthetic owned listener succeed, unknown CA and insecure/verbose settings fail, redirects never reach the target, oversized declared/chunked bodies and hanging response fail, stop cancels pending bootstrap without spawning the backend, private URL file/access/format constraints are enforced. No secret URL appears in child output. Real subscription providers are not contacted.
- OpenVPN suite: generated local CA/client certificate and matching key; real sing-box 1.14.11 `check -c stdin` accepted four synthetic variants (UDP, TCP, tls-crypt, tls-auth). Strict unsafe-directive rejection, private file permission guard, no direct/TUN route configuration, endpoint DNS choice and synthetic owned child lifecycle passed. The real loopback labs below verify actual UDP and TCP certificate-authenticated connections, including UDP with tls-crypt and TCP with tls-auth, and server-pushed private DNS in both wrapped cases.

**Real managed loopback lab (Linux):** [all five cases passed](https://github.com/Skiftare/vpn-for-omp/actions/runs/52249778868) with stock OMP 19.8.15, pinned sing-box 1.14.11, and real native receivers: VLESS TLS/TCP, VMess WebSocket/TLS, Hysteria2 QUIC/UDP, OpenVPN UDP and OpenVPN TCP. The [exact fixture and workflow](https://github.com/Skiftare/vpn-for-omp/tree/171bd7b1816da1000a1010f2257d5c575b4824ab) exercise the production `/vpn-start` handler via a test-only CLI adapter in a disposable loopback-only network namespace, with all process capabilities dropped and no default route. A process-local test CA is trusted without changing the system store. The OpenVPN client and server both use internal network stacks (`system:false`), and the virtual destination has no host route. Each case recorded one HTTPS/SSE model POST from the receiver's explicit source address `127.0.0.2`, one independent alternate-provider POST directly from `127.0.0.1`, and no proxy-auth header at the model origin. All 15 negative cases (bad authentication, untrusted receiver CA, receiver stopped) returned a nonzero OMP exit and **zero model-origin requests**; routes remained unchanged and owned proxy listeners closed. These timestamped receiver/origin observations are an application-level trace, not a packet capture or a guarantee about unobserved network attempts. No real corporate/public server or credentials, Windows-managed AWG runtime, or other protocol variants were tested in this initial lab.

**Additional real managed variants (Linux):** [all three passed](https://github.com/Skiftare/vpn-for-omp/actions/runs/52263596528) using the [exact fixture and workflow](https://github.com/Skiftare/vpn-for-omp/tree/738169a443d07d6f4d67260d746900c5e83ec31d): VLESS Reality/XTLS Vision TCP with native generated keypair and a local-only TLS 1.3 handshake target; OpenVPN UDP/tls-crypt and OpenVPN TCP/tls-auth, each with a server-pushed private DNS address inside the userspace tunnel. The actual receiver observed two DNS queries for `corp-lab.invalid` in each OpenVPN positive case, resolved it to the synthetic virtual HTTPS/SSE destination, and forwarded one model POST from `127.0.0.2`. The separate alternate model remained direct from `127.0.0.1` with no additional private DNS queries. Wrong VLESS UUID or Reality public key, wrong OpenVPN control-wrap key, unknown private hostname, and receiver outage all failed without reaching the model origin (nine negative cases, zero origin requests); routes remained unchanged. The [standard regression suite](https://github.com/Skiftare/vpn-for-omp/actions/runs/52263596398) also passed. This is application-level local evidence, not a syscall-level DNS audit, proof of no unobserved attempts, or a guarantee for other protocol combinations (including gRPC) or actual corporate servers/DNS.

HTTPS/CONNECT and alias behavior are tested with synthetic loopback only. A synthetic private hostname, `corp-lab.invalid`, is forwarded by CONNECT and mapped locally by the proxy; TLS SNI/SAN is validated. Direct model POST was absent, but syscall-level DNS audit was blocked by the environment. Real corporate tunnel and corporate DNS remain untested; the isolated OpenVPN private DNS proof above uses only synthetic endpoints.

References: [provider extension API](https://github.com/can1357/oh-my-pi/blob/022f05f52cfd3a3806e356b32be47909061ff249/packages/coding-agent/src/extensibility/extensions/types.ts#L2601-L2620), [provider dispatch](https://github.com/can1357/oh-my-pi/blob/022f05f52cfd3a3806e356b32be47909061ff249/packages/ai/src/stream.ts#L595-L614), [explicit model resolution](https://github.com/can1357/oh-my-pi/blob/022f05f52cfd3a3806e356b32be47909061ff249/packages/coding-agent/src/sdk.ts#L4160-L4190), [connection warmup](https://github.com/can1357/oh-my-pi/blob/022f05f52cfd3a3806e356b32be47909061ff249/packages/ai/src/providers/connection-prewarm.ts#L16-L43). The stock OMP upstream is MIT licensed; no upstream implementation is vendored here.

Primary protocol schemas: [VLESS](https://sing-box.sagernet.org/en/docs/configuration/outbound/vless/), [VMess](https://sing-box.sagernet.org/en/docs/configuration/outbound/vmess/), [Hysteria2](https://sing-box.sagernet.org/en/docs/configuration/outbound/hysteria2/), [Hysteria URI](https://v2.hysteria.network/docs/developers/URI-Scheme/), [VMess share link](https://github.com/2dust/v2rayN/wiki/Description-of-VMess-share-link), [sing-box stdin config source](https://github.com/SagerNet/sing-box/blob/v1.14.11/cmd/sing-box/cmd_run.go).
