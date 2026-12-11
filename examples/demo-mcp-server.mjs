// Minimal MCP server (stdio) protected by the kill switch.
//
// Every tool call goes through `guarded()`, which refuses to run while the switch is locked.
// Configure it with the KILLSWITCH_* environment variables (see client/killswitch-client.mjs).
//
//   KILLSWITCH_URL=https://switch.example.com KILLSWITCH_DEVICE=my-pc KILLSWITCH_SCOPE=sql \
//   KILLSWITCH_KEY_FILE=... KILLSWITCH_PUBKEY_FILE=... node examples/demo-mcp-server.mjs
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { createKillSwitch, KillSwitchLocked } from '../client/killswitch-client.mjs';

const killSwitch = createKillSwitch();
await killSwitch.start();

const server = new McpServer({ name: 'demo-mcp-server', version: '0.1.0' });

/** Wraps a tool handler: while the switch is locked the call is refused with a machine-readable error. */
function guarded(handler) {
  return async (...args) => {
    try {
      killSwitch.assertUnlocked();
      return await handler(...args);
    } catch (e) {
      if (e instanceof KillSwitchLocked) {
        return { isError: true, content: [{ type: 'text', text: JSON.stringify({ killSwitch: true, message: e.message, ...e.info }) }] };
      }
      throw e;
    }
  };
}

server.registerTool('ping', { description: 'Returns "pong"' }, guarded(async () => ({ content: [{ type: 'text', text: 'pong' }] })));

server.registerTool(
  'echo',
  { description: 'Returns the given text', inputSchema: { text: z.string() } },
  guarded(async ({ text }) => ({ content: [{ type: 'text', text }] })),
);

await server.connect(new StdioServerTransport());
