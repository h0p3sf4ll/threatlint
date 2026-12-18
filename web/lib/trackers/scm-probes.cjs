'use strict';

/**
 * The source-control entries the Issue-management connection list publishes, one file per provider family in
 * ./scm-probes/: GitHub (github.com, Enterprise Cloud, Enterprise Server, App), Azure DevOps, GitLab and
 * Bitbucket (Cloud and Data Center). They only test a saved credential (and Settings hands it to source
 * activation through ../connection-activation.cjs); they have no ticket operations. Their contract is
 * documented above the ADAPTERS table in ./registry.cjs. The source-control adapters themselves live in
 * ../scm-providers/.
 */
const { frozen } = require('./shared.cjs');

module.exports = frozen({
  ...require('./scm-probes/github.cjs'),
  ...require('./scm-probes/azure-devops.cjs'),
  ...require('./scm-probes/gitlab.cjs'),
  ...require('./scm-probes/bitbucket.cjs'),
});
