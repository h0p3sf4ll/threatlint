'use strict';

/**
 * A saved report made by the page itself, for smokes of the desktop window (tests/desktop-smoke.cjs
 * in Electron, tests/desktop-launch-cookie-browser-smoke.cjs in Chromium). Both send the same two
 * POSTs, so the CI smoke proves the requests the Electron smoke relies on: a local workspace for
 * `repoPath`, then a report saved over MCP (save_report), which runs no model. Each request carries
 * only what the window carries (the launch cookie). Answers the report's metadata (mdUrl, …).
 */
async function saveReportFromPage(page, { repoPath, markdown }) {
  return page.evaluate(
    async ({ repoPath, markdown }) => {
      const post = async (url, body, headers = {}) => {
        const response = await fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', ...headers },
          body: JSON.stringify(body),
        });
        if (!response.ok) throw new Error(`POST ${url} answered ${response.status}`);
        return response.json();
      };
      const { sessionId } = await post('/api/session/local', { repoPath });
      const answer = await post(
        '/api/mcp',
        {
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: {
            name: 'save_report',
            arguments: { sessionId, agentId: 'appsec-code-reviewer', markdown, confirm: true },
          },
        },
        { Accept: 'application/json, text/event-stream' },
      );
      if (answer.result?.isError || !answer.result?.structuredContent?.result)
        throw new Error('save_report did not save the report');
      return answer.result.structuredContent.result;
    },
    { repoPath, markdown },
  );
}

module.exports = { saveReportFromPage };
