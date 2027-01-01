<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/logo-dark.png">
    <img alt="Authio" src=".github/logo-light.png" width="220">
  </picture>
</p>

# @useauthio/edge

> Part of **[Authio Lobby](https://authio.com/products/lobby)** —
> Authio's drop-in passwordless authentication. Learn more at
> https://authio.com/products/lobby.

Verify Authio JWTs at any edge runtime — Cloudflare Workers, Vercel Edge, Deno Deploy, Bun, and Node. JWKS is fetched once and cached. No round-trip to auth-core on the hot path.

## Install

```bash
pnpm add @useauthio/edge
```

## Quick start

```ts
import { EdgeAuth } from "@useauthio/edge";

const auth = new EdgeAuth({
  apiUrl: "https://identity.authio.com",
  projectId: "proj_…", // only accept tokens issued for your project
});

export default {
  async fetch(req: Request) {
    const session = await auth.verifyRequest(req);
    if (!session) return new Response("Unauthorized", { status: 401 });
    return Response.json({ userId: session.userId, orgId: session.orgId });
  },
};
```

`verify` and `verifyRequest` return a session only for a user sign-in. Machine-to-machine (client-credentials) tokens are refused, and so are widget, developer and platform tokens. To accept M2M tokens on purpose, pass `allowM2M: true`. The returned session then has `m2m: true`, and `userId` is the client id, not a person.

## License

MIT
