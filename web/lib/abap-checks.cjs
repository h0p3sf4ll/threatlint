'use strict';
// OWASP ABAP Code Scanner checks: class -> [title, severity, vulnerability type, CWE (0 = none)].
// Mirrors CHECKS in src/threatlint/abap_scanner.py (tests/test_abap_scanner.py keeps them in sync).
// That test reads this table as text, one double-quoted row per line, so the formatter leaves it alone.
// prettier-ignore
const CHECKS = Object.freeze({
  CheckAbapOutgoingFtpConn: ["Insecure Outgoing FTP Connection", "Low", "Unencrypted Communications", 319],
  CheckBrokenAuthCheck: ["Insufficient Authorization Check Vulnerability", "Medium", "Access Control Bypass", 285],
  CheckCallTransformation: ["Possible XML Injection Vulnerability in CALL TRANSFORMATION", "High", "XML Injection", 91],
  CheckCrossSiteScripting: ["Cross-Site Scripting (XSS) Vulnerability in Output Handling", "High", "Cross-Site Scripting", 79],
  CheckDangerousAbapCommands: ["High-Risk ABAP Statement Usage", "Medium", "Validation Required", 20],
  CheckDeleteDynpro: ["Unauthorized Screen Deletion Risk", "High", "Denial of Service", 400],
  CheckDirectoryTraversalCRstrbReadBuffered: ["Directory Traversal Vulnerability in C_RSTRB_READ_BUFFERED Call", "Medium", "Path Traversal", 22],
  CheckDirectoryTraversalCallAlerts: ["Directory Traversal Vulnerability in CALL ALERTS", "Medium", "Path Traversal", 22],
  CheckDirectoryTraversalDeleteDataset: ["Directory Traversal Vulnerability in DELETE DATASET", "High", "Path Traversal", 22],
  CheckDirectoryTraversalReadDataset: ["Directory Traversal Vulnerability in READ DATASET", "High", "Path Traversal", 22],
  CheckDirectoryTraversalRfcRemoteFile: ["Directory Traversal Vulnerability in RFC_REMOTE_FILE", "High", "Path Traversal", 22],
  CheckDirectoryTraversalTransfer: ["Directory Traversal Vulnerability via TRANSFER", "High", "Directory Traversal", 22],
  CheckDosInDoLoop: ["Potential Denial of Service (DoS) Vulnerability in DO/ENDDO Loop Construction", "Medium", "DOS", 400],
  CheckDummyAuthCheck: ["Ineffective Authorization Checks Detected", "High", "Access Control Bypass", 285],
  CheckExecuteProcedure: ["ADBC Injection Vulnerability in execute_procedure Method", "High", "ADBC Injection", 89],
  CheckExposedSystemCalls: ["Unsafe Exposure of System Call Functionality", "High", "Danger System Call", 749],
  CheckGenerateSubroutinePool: ["Arbitrary Code Execution Risk via Subroutine Pool Generation", "High", "Code Injection", 94],
  CheckGetPersistentByQuery: ["ADBC Injection Vulnerability in get_persistent_by_query Method", "High", "ADBC Injection", 89],
  CheckHardcodedCredentials: ["Hardcoded Credential Detection", "High", "Hard-coded credentials", 798],
  CheckHardcodedITIN: ["Exposed Individual Taxpayer Identification Number (ITIN) Detection", "High", "Information Exposure", 200],
  CheckHardcodedIpAddresses: ["Using hardcoded IP addresses is security-sensitive", "Low", "Information Disclosure", 200],
  CheckHardcodedUrls: ["Exposed Hardcoded URL Detection", "Medium", "Information Disclosure", 200],
  CheckHardcodedUserAuth: ["Insecure Authorization: Hardcoded User Property Dependency", "Critical", "Insecure Authorization", 285],
  CheckOSCommandInjectionCFunction: ["OS Command Injection Vulnerability in C Function Calls", "High", "OS Command injection", 78],
  CheckOSCommandInjectionCallSystem: ["OS Command Injection Vulnerability in CALL SYSTEM statement", "High", "OS Command injection", 78],
  CheckOSCommandInjectionClientOS: ["OS Command Injection Vulnerability in GUI Function statement", "High", "OS Command injection", 78],
  CheckOSCommandInjectionOpenDatasetFilter: ["OS Command Injection Vulnerability in OPEN DATASET FILTER statement", "High", "OS Command injection", 78],
  CheckOSCommandInjectionRfcRemoteExec: ["OS Command Injection Vulnerability in RFC_REMOTE_EXEC statement", "High", "OS Command injection", 78],
  CheckOSCommandInjectionRfcRemotePipe: ["OS Command Injection Vulnerability in RFC_REMOTE_PIPE statement", "High", "OS Command injection", 78],
  CheckOSCommandInjectionSxpg: ["OS Command Injection Vulnerability in SXPG Function", "High", "OS Command injection", 78],
  CheckWeakHashingAlgorithms: ["Using weak hashing algorithms", "Critical", "Weak Cryptography", 328],
});
const BY_TITLE = new Map(
  Object.entries(CHECKS).map(([name, [title]]) => [title.toLowerCase(), name]),
);
const SECRET_CHECKS = new Set([
  'CheckHardcodedCredentials',
  'CheckHardcodedITIN',
  'CheckHardcodedUserAuth',
]);
/** Report Title -> check class; unknown (custom) checks get a stable synthetic ID like the CLI. */
function checkForTitle(title) {
  const known = BY_TITLE.get(
    String(title || '')
      .trim()
      .toLowerCase(),
  );
  if (known) return known;
  const slug = String(title || '')
    .replace(/[^A-Za-z0-9]+/g, ' ')
    .trim()
    .split(' ')
    .filter(Boolean)
    .map(w => w[0].toUpperCase() + w.slice(1).toLowerCase())
    .join('')
    .slice(0, 60);
  return `Custom${slug || 'Check'}`;
}
module.exports = { CHECKS, SECRET_CHECKS, checkForTitle };
