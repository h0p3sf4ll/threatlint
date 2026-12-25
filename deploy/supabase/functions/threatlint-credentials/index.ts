// The entrance of the credential service on Supabase Edge Functions. What it does is in service.mjs,
// which the Workbench's tests run in Node (web/tests/credential-service.test.cjs).
import { createCredentialService } from './service.mjs';

Deno.serve(
  createCredentialService({
    projectUrl: Deno.env.get('SUPABASE_URL') ?? '',
    key: Deno.env.get('THREATLINT_CREDENTIALS_KEY') ?? '',
    previousKeys: Deno.env.get('THREATLINT_CREDENTIALS_PREVIOUS_KEYS') ?? '',
  }),
);
