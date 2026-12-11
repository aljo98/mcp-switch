# mcp-switch

A remote kill switch for MCP servers: a Cloudflare Worker + Durable Object that verifies **only** the owner's passkey (from a phone) and acts as a fast on/off switch for your MCP servers.
It does **not** change database permissions or restrict the database itself. That stays in the database.

## How it works

- The owner's phone (PWA, WebAuthn passkey + biometrics) unlocks a scope for 15 min / 1 h / 8 h, or locks it. **LOCK ALL** is also a PWA shortcut.
- A *scope* is a group of MCP servers that are unlocked together. The two scopes in this repo, `sql` and `memory`, are examples: see [Customizing the scopes](#customizing-the-scopes).
- The Worker signs a **lease** (ES256, valid for 5 minutes). MCP servers and bridges verify the lease locally with an embedded public key. Without a valid lease **every tool is refused** (fail-closed).
- A lock travels over a WebSocket (< 3 s, about 15 ms measured locally). Otherwise it takes effect at the next heartbeat or lease expiry (5 minutes at most).
- Devices (PC, container, desktop client) each have their own ECDSA key. After enrolling, the owner approves a device by comparing its fingerprint, and approves it per scope.
- Code hash (`hashEnforce`): the owner approves the hash of an MCP server's `dist/` folder. Changed code does not get a lease.
- Recovery: the first registration returns a recovery code (store it offline). Using it locks everything and revokes the old passkeys.

## Tests

```bash
npm install
node scripts/init-dev.mjs      # once: .dev.vars + local public key
npm test                       # e2e: local Worker + programmatic WebAuthn authenticator
npm run test:integration       # real MCP server processes (examples/demo-mcp-server.mjs) under the switch
npm run typecheck
```

## Protecting an MCP server

Copy [`client/killswitch-client.mjs`](client/killswitch-client.mjs) into your MCP server (no dependencies, Node >= 20; `npm run sync-client -- <destination>` does the copy and keeps copies marked as generated), then guard every tool:

```js
import { createKillSwitch, KillSwitchLocked } from './killswitch-client.mjs';

const killSwitch = createKillSwitch(); // configured by KILLSWITCH_* environment variables
await killSwitch.start();

// at the top of every tool handler:
killSwitch.assertUnlocked(); // throws KillSwitchLocked while locked
```

[`examples/demo-mcp-server.mjs`](examples/demo-mcp-server.mjs) is a complete working example built on the official MCP SDK.
While `KILLSWITCH_URL` is not set the client is **disabled** (a warning is logged). That is meant for development only.

## Deployment (production)

1. `npx wrangler login` (Cloudflare account).
2. In `wrangler.jsonc` (`env.production`) replace `switch.example.com` with your own subdomain, in three places (`routes`, `RP_ID`, `ORIGIN`). **The passkey RP_ID is bound to the domain, so do not change it later.**
3. Create the lease signing key:
   ```bash
   npm run keygen -- lease          # lease.private.jwk.json (SECRET) + lease.public.jwk.json
   ```
4. Set the secrets:
   ```bash
   npx wrangler secret put LEASE_PRIVATE_JWK --env production   # contents of lease.private.jwk.json
   npx wrangler secret put ENROLL_TOKEN --env production         # one-time token for the first passkey registration
   npx wrangler secret put PANIC_TOKEN --env production          # token that can only LOCK (e.g. for a phone shortcut)
   npx wrangler secret put NTFY_URL --env production             # optional: push notifications (ntfy)
   ```
   Then delete `lease.private.jwk.json` from disk (keep it in a password manager).
5. `npm run deploy`
6. On the phone open `https://switch.<your-domain>` → *Add to Home Screen* → register a passkey with `ENROLL_TOKEN` → **store the recovery code**. After the first registration `ENROLL_TOKEN` stops working.
7. Enroll each device (every computer / container that runs an MCP server):
   ```bash
   node client/killswitch-cli.mjs enroll my-pc --url https://switch.<your-domain>
   node client/killswitch-cli.mjs enroll my-container --url https://switch.<your-domain> --key-file ./data/my-container.key.json
   ```
   In the app compare the fingerprint and approve each device for its scope(s).
8. Public key: give every client `lease.public.jwk.json` (a file it can read, referenced by `KILLSWITCH_PUBKEY_FILE`, or the JSON itself in `KILLSWITCH_PUBKEY`).
9. Code hash (optional, recommended): `node client/killswitch-cli.mjs hash path/to/mcp-server/dist` → approve the hash in the app for the right scope, and only then turn on *hashEnforce*. **After every rebuild of `dist/` the hash must be approved again.**
10. Client environment:

    | Variable | Meaning |
    |---|---|
    | `KILLSWITCH_URL` | `https://switch.<your-domain>`. Without it the client is disabled |
    | `KILLSWITCH_DEVICE` | name of the approved device (e.g. `my-pc`) |
    | `KILLSWITCH_SCOPE` | scope of this process (e.g. `sql` or `memory`) |
    | `KILLSWITCH_KEY_FILE` | device private key (default `~/.mcp-switch/<device>.key.json`) |
    | `KILLSWITCH_PUBKEY` / `KILLSWITCH_PUBKEY_FILE` | public lease key (JWK) |
    | `KILLSWITCH_HASH_PATHS` | folders/files to hash (default: folder of the entry script) |
    | `KILLSWITCH_HEARTBEAT_S` | lease renewal interval (default 20 s; 60 s while the WebSocket is connected) |
    | `KILLSWITCH_GRACE_S` | tolerance for network outages after the lease expires (default 0 = fail-closed) |

11. Restart the MCP servers and bridges so they pick up the new environment.

## Customizing the scopes

The scope list lives in one place on the server, `SCOPES` in [`src/util.ts`](src/util.ts), and the PWA reads it from `/api/public`. To use your own scope names, change that list and, optionally, the labels in `SCOPE_LABEL` in [`public/app.js`](public/app.js). The tests use `sql` and `memory`, so rename them there too.

## Known limitations (honestly)

- Anyone with admin rights on the host that runs an MCP server can start the server **without** `KILLSWITCH_*` or change its code. The switch guards against misuse and against stolen or outside access through your own paths, not against the machine's administrator. The code hash detects tampering; it is not a barrier.
- A lock is instant only while the WebSocket is connected. Otherwise it takes up to the lease lifetime (5 minutes), which is why the TTL is short.
- Whoever takes over your Cloudflare account, or your phone together with its passkey, can unlock. Protect the account with 2FA and use the recovery code only if you lose the phone.
- MCP instances started without this setup (for example from a different config) are not protected.

## License

MIT, see [LICENSE](LICENSE).
