# Private manual · Cloudflare Access

Optional. The public GitHub Pages site has no API transport. This Worker serves its own authenticated copy on a separate hostname. The private page requires a connection. For offline use, keep the static manual or USB copy. No API keys belong in this repository, the browser or a GitHub Pages build.

## Deploy once

Use a trusted workstation with Node.js 22 or newer and an account with Cloudflare Workers and Zero Trust access. The Manual and Private folders must be adjacent. From Private, run the following in PowerShell or a terminal.

~~~sh
npm ci
npm run check
npx wrangler login
npm run deploy
~~~

Record the HTTPS workers.dev origin from the deploy output. A 403 is expected until you finish setup. If you already use the Worker name or rate limit namespace 74108, choose a distinct value in wrangler.jsonc before deploying.

1. In the Cloudflare dashboard, open Workers & Pages, select network-manual-private and go to Settings → Domains & Routes. Enable Cloudflare Access on the workers.dev route. Preview URLs are disabled.
2. In Zero Trust, review the Access application covering the entire hostname, including /ask. Require sign-in and restrict the Allow policy to your exact email. Remove any broad policy, public bypass or service-token access. Confirm your identity provider supplies the email claim. Copy the application AUD tag and team domain.
3. In the same terminal run the following commands one at a time. Paste each value only at the CLI's prompt. Do not put values in the command itself, a public file or chat.

~~~sh
npx wrangler secret put PRIVATE_ORIGIN
npx wrangler secret put TEAM_DOMAIN
npx wrangler secret put ACCESS_AUD
npx wrangler secret put ALLOWED_EMAIL
npx wrangler secret put OPENAI_API_KEY
~~~

| Secret | Expected value |
|---|---|
| PRIVATE_ORIGIN | Exact HTTPS Worker origin, no trailing slash or path |
| TEAM_DOMAIN | https://your-team.cloudflareaccess.com with no trailing slash |
| ACCESS_AUD | Application audience tag for this hostname |
| ALLOWED_EMAIL | Your single permitted email address |
| OPENAI_API_KEY | Dedicated OpenAI project key with Responses API access |

4. Open the Worker URL in a private browser window. Confirm it requires sign-in. After login, enable **Settings → Ask OpenAI** for this tab. Test with a generic question. The indicator changes to AI connected only after a successful response. Authentication expiration may require a reload.
5. Repeat npm run check and npm run deploy to publish later updates. The Worker bundles the manual at deploy time. Updates to GitHub Pages alone do not change it.

## Operation

The Worker checks the Access token signature, issuer, expiration, audience and email. Only same-origin JSON posts with the custom header are accepted. No CORS access is granted. The six-request-per-minute limiter is approximate and distributed by location. It is not a spending cap. Enable OpenAI project billing alerts. API requests are billed separately. The only user content submitted is the typed question. Remove sensitive details. Requests use store=false and provider data policies apply.

To disable AI, revoke the OpenAI project key and remove the Worker secret. The Worker fails closed if configuration is missing.

The model name is OPENAI_MODEL in wrangler.jsonc. OpenAI retires models, so if answers stop with "OpenAI returned 404", check [their deprecations page](https://developers.openai.com/api/docs/deprecations), change the name and deploy again. Keep the Access policy enabled until the Worker has been removed.

[Cloudflare Access for Workers](https://developers.cloudflare.com/workers/configuration/routing/workers-dev/) · [Token validation](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/) · [Worker secrets](https://developers.cloudflare.com/workers/configuration/secrets/)
