// The entrance of the GitHub access service on Supabase Edge Functions. What it does is in service.mjs,
// which the Workbench's tests run in Node (web/tests/github-access-service.test.cjs).
import { createGithubService } from './service.mjs';

Deno.serve(
  createGithubService({
    projectUrl: Deno.env.get('SUPABASE_URL') ?? '',
    secretKeys: Deno.env.get('SUPABASE_SECRET_KEYS') ?? '',
    serviceRoleKey: Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '',
    appId: Deno.env.get('THREATLINT_GITHUB_APP_ID') ?? '',
    privateKey: Deno.env.get('THREATLINT_GITHUB_APP_PRIVATE_KEY') ?? '',
  }),
);
