// Hands every request, WebSockets included, to the relay Worker unchanged.
export default { fetch: (request, env) => env.RELAY.fetch(request) };
