# @cldmv/lib-tailscale

Tailscale client library — the official REST API (api.tailscale.com) with the OAuth token exchange inside the library, tailscaled's LocalAPI over its Unix socket, and read/write scope separation. A slothlet API package: `createTailscale` composes the library's own slothlet instance over the package's `api/` and returns that api — the returned object **is** the library's slothlet api. Credentials and config enter through the factory and stay inside the library's own instance (per-instance credential isolation), so any project can use the library. It owns the protocol only — no policy, no Digby concepts.

```js
import { createTailscale } from "@cldmv/lib-tailscale";
const ts = await createTailscale({
	fetch, // the fetch the library uses for REST (and the token exchange); it never opens sockets itself
	tailnet: "example.ts.net", // optional — the documented "-" shorthand is the default
	oauth: { clientId, clientSecret, scopes: ["devices:core:read", "dns:read", "policy_file:read", "devices:routes:read"] }, // the read client
	writeOauth: { clientId, clientSecret, scopes: ["dns", "policy_file", "devices:routes", "devices:core"] }, // the optional separate write client
	localApi: { socket: "/var/run/tailscale/tailscaled.socket", fetch: unixFetch } // the LocalAPI over the Unix socket
});
await ts.capabilities(); // which scope families the configured clients serve, and how writes resolve
await ts.devices.list(); // owned and shared-in (isExternal), with addresses, tags, lastSeen, user
await ts.dns.get(); // nameservers, search paths, magicDns, override (the alpha dns/configuration), splitRoutes
await ts.dns.split.routes.set({ "homelab.example.com": ["100.64.0.53"] }); // PATCH — a per-domain merge; other routes untouched
await ts.dns.split.routes.replace({ "homelab.example.com": ["100.64.0.53"] }); // PUT — the full map, replaced
await ts.dns.search.paths.set(["homelab.example.com"]);
await ts.devices.routes.get("7000000000000001");
await ts.devices.routes.approve("7000000000000001", ["192.0.2.0/24"]); // POST — replaces the enabled set
const { policy, etag } = await ts.policy.get();
await ts.policy.set(policy, { ifMatch: etag }); // refused with a PolicyConflictError if the file changed
await ts.policy.set(nextPolicy, { dryRun: true }); // validates (POST /acl/validate) and returns what would be sent — no write
await ts.local.ip.forwarding(); // the subnet-router prerequisite: { ok, warning }
await ts.local.dns.query("gw-01.example.ts.net"); // what tailscaled's resolver answers — the split-routes-answered check
await ts.local.status(); // the ipnstate.Status document (peers omitted by default)
await ts.local.prefs.patch({ AdvertiseRoutes: ["192.0.2.0/24"] }); // the LocalAPI — needs the operator step
```

## Scope separation

Read scopes and write scopes are separate clients or separately granted; the library never asks for more than the call needs — the token exchange requests exactly the scopes each client declares. A **read** leaf uses the primary client (falling back to the write client when the primary's declared scopes lack the family — a write scope includes its family's read access); a **write** leaf uses the separate `writeOauth` client when one is configured, else the primary client. When a client declares scopes, a leaf whose required scope is missing fails with a typed `ScopeError` **before any request is sent**; when a client declares no scopes, the token carries whatever the client was created with and the server decides. The leaf → scope mapping follows Tailscale's published scope table (`devices:core`, `devices:routes`, `dns`, `policy_file`, `auth_keys` — a write scope includes its family's read access; `all` / `all:read` cover everything).

The OAuth token exchange lives inside the library: a documented client-credentials grant (`POST /api/v2/oauth/token`, Basic auth), the token cached per client and re-exchanged shortly before its expiry — one hour, the documented default when the exchange answers no `expires_in` (a REST 401 drops the cached token and re-exchanges once). Every write leaf takes `{ dryRun: true }`: it validates (through the read-only `POST /acl/validate` for `policy.set`, the LocalAPI `POST check-prefs` for `local.prefs.patch`) and returns `{ dryRun: true, method, path, body, headers }` — what would have been sent, without any credential — and sends no write.

## Credentials

The client ids and secrets and the bearer tokens live in transport closures the factory builds, registered in a module-private per-instance registry (`src/lib/registry.mjs`) keyed by slothlet's runtime `instanceID` — they are **not** in the composed context, which carries no key, no transport and no closure over a credential at all, and nothing the returned api exposes can reach them. The registry map is a `const` inside that one module — it never touches `globalThis` (the r2 review's MA-1: a `Symbol.for` key on globalThis made the credentialed `rest()` one probe away from any api holder), it is loaded once per process through the package `imports` entry `#registry` so the factory entry and every per-instance-loaded leaf share ONE copy, a `#` specifier is unresolvable from outside the package. Registration is **write-once per live instanceID** — a second register for a live id throws, so nobody can swap a live instance's credentialed closures — and it returns the release function for that one entry; there is deliberately no exported bulk release. The entry's whole life is wired through slothlet's **config-level** `lifecycle` subscribers (`init` registers, `shutdown` releases — the same wiring survives a reload, which a runtime `lifecycle.on(...)` subscription does not), so the credentials never outlive the instance they serve; slothlet 3.22.1's plain `reload()` rotates the instanceID (`<id>_reload_<ts>`, no `init` emitted), which the registry normalizes by keying on the id with that one documented suffix stripped — the slothlet 4.0 sequence (#1072/#1077: shutdown → reload() → the instance loads again, emitting `init`) is the swap point where that normalization can be dropped. **Stated honestly:** the store is a strong `Map`, so it pins each registered entry — closures, credentials, token cache — until the instance's `shutdown` fires; a composed api abandoned without `api.slothlet.shutdown()` keeps its credentials reachable, by the registry alone, for the rest of the process's life (the entry is inert — nothing the api exposes reaches it — but its memory is not reclaimed). The registered entry exposes ONLY `call(leafName, args)` and `page(leafName, args)`: the closures answer **route-table leaf names only** — the caller names a route (`keys.delete`, `dns.split.routes.set`, `local.status`, ...) and passes its args — the closure owns the method, the path, the scope and the dry-run gate, validates every id slot itself (missing, empty, `.` and `..` refused), and refuses any name outside its tables, so even a leaked transport can do nothing a leaf cannot. Every credentialed fetch sets `redirect: "manual"`, so a redirecting api base cannot walk a token off the configured origin. `apiBase` must be `https:` (or `http:` on a loopback host for local development), with no userinfo and no other scheme — anything else is a `ConfigError`. The tokens are never logged, never put in error messages or thrown objects, never written to disk, and never read from the environment. `oauth` / `writeOauth` may also arrive as a function (sync or async) or a promise — resolved once when the instance composes. Every failure is a typed error from `src/lib/errors.mjs` — `ConfigError`, `AuthError` (the token exchange), `ApiError`, `PolicyConflictError` (a stale `If-Match`, HTTP 412), `ScopeError`, `LocalError` — with `isTailscaleError(err)` as the type guard. The library never exits the process.

## The two API paths

The **REST API** (`api.tailscale.com/api/v2/...`) carries the tailnet: devices (list, get, authorize, rename, tags, key expiry, subnet routes), DNS (nameservers, search paths, MagicDNS, split DNS), the policy file (get, validate, set with ETag) and auth keys (list, create, delete). The **LocalAPI** (tailscaled's Unix socket, `http://local-tailscaled.sock/localapi/v0/...` over the injected socket fetch) carries the local node: status, whois, and prefs (read + the MaskedPrefs patch). The LocalAPI is local-trust — no OAuth client, no scopes; the OS-level tailscaled operator step is the consumer's deploy concern. `docs/api-coverage.md` inventories what is implemented and what is deliberately later.

## Engines and the require form

`engines.node` and `devEngines` are both `>=24.15.0` (slothlet-based floor). The package is ESM with a CommonJS shim: `require("@cldmv/lib-tailscale")` loads the ESM entry synchronously (Node's `require(esm)`) and returns the factory itself, so `require("@cldmv/lib-tailscale")({ fetch, ... })` works; on Node older than the floor it throws a typed `ERR_REQUIRE_ESM` pointing at `import()` instead.

## In a checkout

Tests run against `src/` through the `lib-tailscale-dev` condition (set it once per shell with `export NODE_OPTIONS=--conditions=lib-tailscale-dev`, or let the vitest config set it for the workers):

| Run                                                        | Resolves to                                            |
| ---------------------------------------------------------- | ------------------------------------------------------ |
| `node app.mjs`                                             | `dist/index.mjs` (`ERR_MODULE_NOT_FOUND` if not built) |
| `NODE_OPTIONS=--conditions=lib-tailscale-dev node app.mjs` | `src/index.mjs`                                        |

`npm test` runs the vitest suite through `@cldmv/vitest-runner` (`tests/run-vitest.mjs`) and then `test:cjs` (build + the CJS entry check under `node --test`) and `test:dist` (build + the full suite against `dist/` via `--mode=dist`); `npm run coverage` measures the composed leaves through the query-stripping provider in `.configs/coverage-provider.mjs`. `npm run build` builds `dist/` one file per module (slothlet scans the `api/` tree at runtime, so the build keeps it) and copies `src/index.cjs` verbatim. `scripts/record-fixtures.mjs` is the maintainer-only fixture recorder (npm run record:fixtures) — agents never run it; it reads the documented endpoints with runtime-supplied credentials, scrubs every name, address, key, id and token, writes to the gitignored `tmp/recordings/`, and fails its own self-check if a real value survives. Fixtures under `tests/fixtures/` are hand-written from Tailscale's published documentation, the official Go clients' sources and tailscaled's own sources — each fixture's `_source` field names where its shapes come from; no fixture is captured from a live API or a live tailnet, and every name in them is an example.com / example.ts.net documentation name.

## License

Apache-2.0 — see [LICENSE](LICENSE).
