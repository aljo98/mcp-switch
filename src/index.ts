import type { Env } from './util';
export { SwitchDO } from './switch';

/** All /api/* requests go to a single Durable Object (one, immediately consistent state). The static PWA is served by "assets". */
export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/')) {
      const stub = env.SWITCH.get(env.SWITCH.idFromName('main'));
      return stub.fetch(request);
    }
    return new Response('Not found', { status: 404 });
  },
};
