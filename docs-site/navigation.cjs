'use strict';

// Keep repository runbooks and review reports outside the user documentation.
const category = (label, items, collapsed = true) => ({ type: 'category', label, collapsed, items });
const sidebar = [
  'index',
  category('Getting started', ['start-here', 'learning', 'setup', 'model-providers', 'profiles', 'glossary', 'troubleshooting'], false),
  category('Core workflows', ['workbench', 'security-scanner', 'code-scanning', 'mobsf', 'detect-xshell', 'bom', 'threat-modeling', 'finding-intelligence', 'reports', 'dashboards', 'sidekick']),
  category('Integrations', ['integrations', 'github-app', 'bitbucket', 'gitlab', 'aws-parameters', 'shared-library', 'aws-ip-ranges', 'avit-integration', 'integrations/defectdojo', 'integrations/sonarqube', 'integrations/codesonar', 'integrations/datadog-saist', 'integrations/owasp-abap', 'teams', 'mcp']),
  category('Automation', ['ide', 'github-actions', 'ci-templates', 'review-orchestration', 'avit-orchestrator']),
  category('Reference', ['mcp-tools', 'http-api', 'websocket', 'agents', 'runtime-redteam', 'assurance', 'semgrep-policies', 'integrations/README', 'integrations/authoring', 'web-app']),
];
const publishedIds = sidebar.flatMap(item => typeof item === 'string' ? [item] : item.items);
const retired = [
  { file: 'architecture.md', route: 'architecture' },
  { file: 'development.md', route: 'development' },
  { file: 'code-quality-review.md', route: 'code-quality-review' },
  { file: 'platform-validation.md', route: 'platform-validation' },
  { file: 'request-completion.md', route: 'request-completion' },
  { file: 'narration.md', route: 'narration' },
  { file: 'media/README.md', route: 'media' },
  { file: 'marketing-site.md', route: 'marketing-site' },
  { file: 'spaceship-deployment.md', route: 'spaceship-deployment' },
  { file: 'security-platform.md', route: 'security-platform', redirect: '/docs/security-scanner/' },
  { file: 'web-vps-deployment.md', route: 'web-vps-deployment' },
  { file: 'detect-2shell.md', route: 'detect-2shell', redirect: '/docs/detect-xshell/' },
];
module.exports = { sidebar, publishedIds, retired };
