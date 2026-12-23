'use strict';
const { HttpError } = require('./http.cjs');

/**
 * Parse a repository link. `connections` (source summaries) is optional: a link on a host that matches a connected
 * GitLab Self-Managed connection is read as GitLab, because such paths are otherwise ambiguous with Bitbucket Data Center.
 */
function sourceLink(value, connections = []) {
  if (!value) return null;
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new HttpError('Use a GitHub, Azure DevOps, Bitbucket or GitLab HTTPS repository link');
  }
  const cloud = ['github.com', 'dev.azure.com', 'bitbucket.org', 'gitlab.com'].includes(
    url.hostname,
  );
  // Only a Bitbucket Data Center or GitLab Self-Managed link may carry a port; cloud providers use fixed origins.
  if (
    url.protocol !== 'https:' ||
    (cloud && url.port) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash
  )
    throw new HttpError('Source links must use HTTPS without credentials, queries, or fragments');
  const parts = url.pathname
    .replace(/\.git\/?$/, '')
    .split('/')
    .filter(Boolean)
    .map(decodeURIComponent);
  if (url.hostname === 'github.com' && parts.length === 2)
    return { url: url.href, provider: 'github', repository: parts.join('/') };
  if (url.hostname === 'dev.azure.com' && parts.length === 4 && parts[2] === '_git')
    return {
      url: url.href,
      provider: 'azure-devops',
      organization: parts[0],
      repository: `${parts[0]}/${parts[1]}/${parts[3]}`,
    };
  if (
    url.hostname === 'bitbucket.org' &&
    parts.length >= 2 &&
    (parts.length === 2 || ['src', 'branch', 'branches'].includes(parts[2]))
  ) {
    return {
      url: `https://bitbucket.org/${parts[0]}/${parts[1]}`,
      provider: 'bitbucket',
      organization: parts[0],
      repository: `${parts[0]}/${parts[1]}`,
    };
  }
  // GitLab: group[/subgroup...]/project[/-/tree/branch]. Self-managed paths may also start with a relative URL root,
  // so the resolver matches the repository root URL against each project's webUrl as well as its full path.
  const host = url.host.toLowerCase();
  const marker = parts.indexOf('-');
  const project = marker >= 0 ? parts.slice(0, marker) : parts;
  const connectedGitlab = connections.some(
    item =>
      item?.provider === 'gitlab' && String(item.host || item.account || '').toLowerCase() === host,
  );
  const connectedServer = connections.some(
    item =>
      item?.provider === 'bitbucket-server' &&
      String(item.host || item.account || '').toLowerCase() === host,
  );
  const serverPath =
    parts.some((part, index) => part === 'projects' && parts[index + 2] === 'repos') ||
    parts.includes('scm');
  const gitlab =
    url.hostname === 'gitlab.com' ||
    (!cloud && (marker >= 0 || (connectedGitlab && !(connectedServer && serverPath))));
  if (
    gitlab &&
    project.length >= 2 &&
    project.length <= (url.hostname === 'gitlab.com' ? 21 : 25) &&
    project.every(part => part !== '.' && part !== '..')
  ) {
    return {
      url: `${url.origin}/${project.map(encodeURIComponent).join('/')}`,
      provider: 'gitlab',
      organization: host,
      repository: project.join('/'),
    };
  }
  // Bitbucket Data Center: [context]/projects/KEY/repos/slug[/browse] or [context]/scm/key/slug(.git).
  const projects = parts.findIndex(
    (part, index) => part === 'projects' && parts[index + 2] === 'repos',
  );
  if (!cloud && projects >= 0 && parts.length >= projects + 4) {
    return {
      url: url.href,
      provider: 'bitbucket-server',
      organization: url.host,
      repository: `${parts[projects + 1]}/${parts[projects + 3]}`,
    };
  }
  const scmPath = parts.indexOf('scm');
  if (!cloud && scmPath >= 0 && parts.length === scmPath + 3) {
    return {
      url: url.href,
      provider: 'bitbucket-server',
      organization: url.host,
      repository: `${parts[scmPath + 1]}/${parts[scmPath + 2]}`,
    };
  }
  throw new HttpError(
    'Use the repository root URL from GitHub, dev.azure.com, bitbucket.org, gitlab.com, or your Bitbucket Data Center or GitLab server; choose the branch separately',
  );
}
function createSourceResolver({ scm, store }) {
  /** organization: whose workspace the checkout is, as it was when the work started (work-scope.cjs). */
  return async (link, branch = '', organization = null) => {
    const target = sourceLink(link, scm.list());
    if (!target) return null;
    for (const connection of scm
      .list()
      .filter(
        item =>
          item.provider === target.provider &&
          (!target.organization ||
            item.account.toLowerCase() === target.organization.toLowerCase()),
      )) {
      for (let page = 1; page <= 100; page++) {
        const result = await scm.repositories(connection.id, { page });
        const repository = result.repositories.find(
          item =>
            item.fullName.toLowerCase() === target.repository.toLowerCase() ||
            item.webUrl?.replace(/\/$/, '').toLowerCase() ===
              target.url.replace(/\/$/, '').toLowerCase(),
        );
        if (repository) {
          const checkout = await scm.checkout(connection.id, {
            repositoryId: repository.id,
            ...(branch ? { branch } : {}),
          });
          const id = store.create(
            checkout.repoPath,
            true,
            checkout.tempDir,
            organization,
            checkout.provenance,
          );
          return { id, repoPath: checkout.repoPath, provenance: checkout.provenance };
        }
        if (!result.hasMore) break;
      }
    }
    throw new HttpError(
      'Connect the source account under Review code → Connect source first, or select an existing workspace. The repository was not accessible with a connected account.',
      412,
    );
  };
}
module.exports = { sourceLink, createSourceResolver };
