// LOCAL TESTING ONLY, never deployed: the relay with Dodo faked, for `wrangler dev` and the desktop
// client's end-to-end test (desktop/core/tests/relay.rs). Any key sent to https://dodo.test is a Remote key.
//   npx wrangler dev test/dev-entry.ts --var DODO_API_BASE:https://dodo.test \
//     --var DODO_REMOTE_PRODUCT_IDS:p_remote --var RELAY_TOKEN_SECRET:<32+ chars>
const real = globalThis.fetch;
globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
  const url = String(input instanceof Request ? input.url : input);
  if (!url.startsWith("https://dodo.test/")) return real(input, init);
  if (url.endsWith("/licenses/activate")) return Response.json({ id: "lki_dev", product: { product_id: "p_remote" } });
  return Response.json({ valid: true });
}) as typeof fetch;

export { default, Group, Subscription } from "../src/index";
