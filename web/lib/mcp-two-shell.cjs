'use strict';

/** Headless *-Shell fleet reviews over the same validated service as the Workbench page. */
function registerTwoShellTools({ tool, z, id, twoShellFleet }) {
  const repositoryName = z.string().min(3).max(300);
  const branches = z.union([
    z.enum(['default', 'all']),
    z.array(z.string().min(1).max(200)).min(1).max(20),
  ]);
  const provider = z.enum([
    'claude',
    'claude-code',
    'bedrock',
    'daybreak',
    'daybreak-bedrock',
    'openai',
    'gemini',
    'copilot',
    'codex',
    'lmstudio',
  ]);
  const options = z
    .record(z.unknown())
    .optional()
    .describe(
      'Additional existing Workbench request fields, such as provider credentials. Validated by the shared service; never overrides explicit IDs. Prefer environment credentials.',
    );
  const paging = {
    offset: z.number().int().min(0).optional(),
    limit: z.number().int().min(1).max(100).optional(),
  };
  const page = (items, { offset = 0, limit = 25 }) => ({
    items: items.slice(offset, offset + limit),
    total: items.length,
    nextOffset: offset + limit < items.length ? offset + limit : null,
  });
  tool(
    'start_xshell_scan',
    'Review many repositories for *-2Shell exposures (React2Shell / Next.js and RSC follow-ups, PHP2Shell, WP2Shell, Node2Shell) and *-4Shell exposures (Log4Shell, Spring4Shell, Text4Shell, Java4Shell) with the appsec-xshell-detector agent on the model provider you choose. Choose all repositories or named ones, and the default branch, all branches, or named branches/wildcards per source. The Workbench only downloads lockfiles, Maven/Gradle build files and runtime pins through the GitHub / Azure DevOps APIs (no clone); the selected model performs the analysis and the report is saved to a new workspace. Poll get_xshell_scan.',
    {
      connections: z
        .array(
          z
            .object({
              connectionId: id,
              repositories: z
                .union([z.literal('all'), z.array(repositoryName).min(1).max(1000)])
                .default('all')
                .describe(
                  '"all", or owner/name (GitHub) and project/repository or organization/project/repository (Azure DevOps).',
                ),
              branches: branches.default('default'),
            })
            .strict(),
        )
        .min(1)
        .max(16)
        .describe('Connection IDs from list_sources.'),
      provider: provider.describe('Model provider that performs the review.'),
      model: z.string().max(200).optional(),
      options,
      workers: z.number().int().min(1).max(8).optional(),
      maxRepositories: z.number().int().min(1).max(200).optional(),
      maxBranchesPerRepository: z.number().int().min(1).max(20).optional(),
      maxTargets: z
        .number()
        .int()
        .min(1)
        .max(200)
        .optional()
        .describe('Repository branches sent to the model (default 100).'),
      confirm: z.literal(true),
    },
    ({ confirm, options: extra, ...input }) => twoShellFleet.start({ ...(extra || {}), ...input }),
    { readOnly: false, openWorld: true },
  );
  tool(
    'list_xshell_scans',
    'List retained *-Shell fleet reviews with status, phase, collection counts, model and saved report references.',
    { ...paging },
    input =>
      page(
        twoShellFleet.list().map(({ recent, ...job }) => job),
        input,
      ),
  );
  tool(
    'get_xshell_scan',
    'Read a *-Shell fleet review. Use section=results with offset/limit to page per-branch collection results, or section=recent for live collection events. Findings are in the saved report (reports[].id, readable with the report tools in sessionId).',
    {
      scanId: id,
      section: z.enum(['results', 'recent']).optional(),
      status: z.enum(['collected', 'not-applicable', 'error']).optional(),
      ...paging,
    },
    ({ scanId, section, status, ...input }) => {
      const job = twoShellFleet.get(scanId);
      if (section === 'recent') return { scanId, section, ...page(job.recent || [], input) };
      if (section === 'results') {
        const results = (job.results || []).filter(item => !status || item.status === status);
        return { scanId, section, status: job.status, ...page(results, input) };
      }
      const { results, recent, ...overview } = job;
      return { ...overview, resultCount: results?.length || 0 };
    },
  );
  tool(
    'cancel_xshell_scan',
    'Cancel a running *-Shell fleet review. Partial results are never reported as clean.',
    { scanId: id, confirm: z.literal(true) },
    ({ scanId }) => twoShellFleet.cancel(scanId),
    { readOnly: false },
  );
}

module.exports = { registerTwoShellTools };
