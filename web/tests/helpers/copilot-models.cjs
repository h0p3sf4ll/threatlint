'use strict';

const { listModels } = require('../../lib/model-catalog.cjs');

/**
 * Tells the model catalog how Copilot serves each model ({ id: 'chat-completions' | 'responses' }), as a Copilot
 * model list would, so a Copilot run picks its adapter without a request leaving the process.
 */
async function primeCopilotModels(endpoints) {
  const data = Object.entries(endpoints).map(([id, protocol]) => ({
    id,
    model_picker_enabled: true,
    capabilities: { type: 'chat', supports: { tool_calls: true } },
    supported_endpoints: protocol === 'responses' ? ['/responses'] : ['/chat/completions'],
  }));
  await listModels(
    'copilot',
    { key: 'primed' },
    {
      fetchImpl: async () =>
        new Response(JSON.stringify({ data }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
    },
  );
}

module.exports = { primeCopilotModels };
