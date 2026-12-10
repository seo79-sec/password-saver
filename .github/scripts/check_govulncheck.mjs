#!/usr/bin/env node
// Runs govulncheck -json directly (no shell `|| true` masking) and verifies:
// 1. govulncheck exited cleanly (status 0 in -json mode) and emitted a valid config event.
// 2. github.com/hashicorp/vault is ONLY imported via github.com/hashicorp/vault/shamir.
// 3. Every finding matches an explicitly reviewed advisory ID below; any new or
//    unreviewed advisory (in stdlib, Wails, x/*, or even hashicorp/vault) fails CI.

import { execFileSync } from 'node:child_process';

// Reviewed HashiCorp Vault server/auth/API advisories reported against
// github.com/hashicorp/vault@v1.14.0 (last MPL-2.0 release).
// PasswordSaver imports ONLY github.com/hashicorp/vault/shamir (pure GF(256)
// Split/Combine for 2-of-3 recovery shares); none of Vault's server, HTTP,
// KV, ACME, LDAP, AWS, JWT, OCSP, or token packages are imported or compiled.
const REVIEWED_VAULT_SHAMIR_ALLOWLIST = new Map([
  ['GO-2023-1986', 'Vault server user enumeration; only shamir GF(256) Split/Combine is imported'],
  ['GO-2023-2063', 'Vault server input validation; only shamir GF(256) Split/Combine is imported'],
  ['GO-2023-2329', 'Vault server memory lifetime; only shamir GF(256) Split/Combine is imported'],
  ['GO-2023-2399', 'Vault server DoS memory exhaustion; only shamir GF(256) Split/Combine is imported'],
  ['GO-2024-2617', 'Vault server auth bypass; only shamir GF(256) Split/Combine is imported'],
  ['GO-2024-2690', 'Vault server OCSP validation; only shamir GF(256) Split/Combine is imported'],
  ['GO-2024-2921', 'Vault server JWT audience validation; only shamir GF(256) Split/Combine is imported'],
  ['GO-2024-2982', 'Vault server exceptional condition handling; only shamir GF(256) Split/Combine is imported'],
  ['GO-2024-3162', 'Vault SSH secrets engine; only shamir GF(256) Split/Combine is imported'],
  ['GO-2024-3191', 'Vault server privilege escalation; only shamir GF(256) Split/Combine is imported'],
  ['GO-2024-3246', 'Vault server DoS memory exhaustion; only shamir GF(256) Split/Combine is imported'],
  ['GO-2025-3662', 'Vault server authorization; only shamir GF(256) Split/Combine is imported'],
  ['GO-2025-3663', 'Vault server error message disclosure; only shamir GF(256) Split/Combine is imported'],
  ['GO-2025-3836', 'Vault server non-CA certificate validation; only shamir GF(256) Split/Combine is imported'],
  ['GO-2025-3837', 'Vault server privilege escalation; only shamir GF(256) Split/Combine is imported'],
  ['GO-2025-3838', 'Vault server plugin configuration RCE; only shamir GF(256) Split/Combine is imported'],
  ['GO-2025-3839', 'Vault server user timing discrepancy; only shamir GF(256) Split/Combine is imported'],
  ['GO-2025-3840', 'Vault server lockout auth bypass; only shamir GF(256) Split/Combine is imported'],
  ['GO-2025-3841', 'Vault TOTP secrets engine code reuse; only shamir GF(256) Split/Combine is imported'],
  ['GO-2025-3842', 'Vault server login MFA rate limit bypass; only shamir GF(256) Split/Combine is imported'],
  ['GO-2025-3848', 'Vault LDAP auth MFA enforcement; only shamir GF(256) Split/Combine is imported'],
  ['GO-2025-3924', 'Vault server complex JSON DoS; only shamir GF(256) Split/Combine is imported'],
  ['GO-2025-4070', 'Vault AWS auth method bypass; only shamir GF(256) Split/Combine is imported'],
  ['GO-2026-5199', 'Vault server auth plugin header sanitization; only shamir GF(256) Split/Combine is imported'],
  ['GO-2026-5247', 'Vault server root token/rekey DoS; only shamir GF(256) Split/Combine is imported'],
  ['GO-2026-5262', 'Vault server ACME DNS SSRF; only shamir GF(256) Split/Combine is imported'],
  ['GO-2026-5487', 'Vault KVv2 metadata/secret deletion policy bypass; only shamir GF(256) Split/Combine is imported'],
]);

function parseJSONStream(text) {
  const objects = [];
  let depth = 0;
  let start = -1;
  let inStr = false;
  let escaped = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inStr) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') {
      inStr = true;
      continue;
    }
    if (ch === '{') {
      if (depth === 0) start = i;
      depth++;
    } else if (ch === '}') {
      depth--;
      if (depth === 0 && start >= 0) {
        objects.push(JSON.parse(text.slice(start, i + 1)));
        start = -1;
      }
    }
  }
  if (depth !== 0 || start !== -1) {
    throw new Error('govulncheck JSON stream appears truncated or malformed');
  }
  return objects;
}

function verifyVaultImports(targets, env) {
  const out = execFileSync('go', ['list', '-f', '{{range .Imports}}{{.}}\n{{end}}', ...targets], {
    encoding: 'utf8',
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const vaultImports = [...new Set(out.split(/\r?\n/).map(s => s.trim()).filter(s => s.startsWith('github.com/hashicorp/vault')))].sort();
  if (vaultImports.length > 0 && (vaultImports.length !== 1 || vaultImports[0] !== 'github.com/hashicorp/vault/shamir')) {
    throw new Error(`Unexpected github.com/hashicorp/vault imports: ${vaultImports.join(', ')}`);
  }
  return vaultImports;
}

function main() {
  const args = process.argv.slice(2);
  let dumpMode = false;
  const env = { ...process.env };
  const targets = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--dump') {
      dumpMode = true;
    } else if (args[i] === '--goos' && i + 1 < args.length) {
      env.GOOS = args[++i];
    } else {
      targets.push(args[i]);
    }
  }
  const checkTargets = targets.length ? targets : ['./...'];
  verifyVaultImports(checkTargets, env);

  // Run govulncheck -json directly; any non-zero exit fails immediately (never masked).
  const raw = execFileSync('go', ['run', 'golang.org/x/vuln/cmd/govulncheck@latest', '-json', ...checkTargets], {
    encoding: 'utf8',
    env,
    maxBuffer: 32 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'inherit'],
  });

  if (!raw.trim()) {
    throw new Error('govulncheck produced an empty report; refusing to treat empty output as clean');
  }
  const objs = parseJSONStream(raw);
  const configs = objs.filter(o => o && typeof o.config === 'object');
  if (configs.length === 0) {
    throw new Error('govulncheck report is missing a config event; scanner did not complete normally');
  }

  const osvs = new Map();
  const findings = new Map();
  for (const obj of objs) {
    if (obj.osv?.id) {
      osvs.set(obj.osv.id, obj.osv.summary || '');
    }
    if (obj.finding?.osv) {
      const id = obj.finding.osv;
      const trace = obj.finding.trace || [];
      const vulnModule = trace[0]?.module || '';
      const prev = findings.get(id) || { mods: new Set(), summary: osvs.get(id) || '' };
      if (vulnModule) prev.mods.add(vulnModule);
      if (!prev.summary && osvs.has(id)) prev.summary = osvs.get(id);
      findings.set(id, prev);
    }
  }

  if (dumpMode) {
    console.log(`configs=${configs.length} findings=${findings.size}`);
    for (const id of [...findings.keys()].sort()) {
      const entry = findings.get(id);
      console.log(`  ['${id}', ${JSON.stringify(entry.summary)}],`);
    }
    return;
  }

  const unwaived = [];
  for (const [id, entry] of findings.entries()) {
    const mods = [...entry.mods].sort();
    const isOnlyVault = mods.length === 1 && mods[0] === 'github.com/hashicorp/vault';
    if (isOnlyVault && REVIEWED_VAULT_SHAMIR_ALLOWLIST.has(id)) {
      continue;
    }
    unwaived.push({ id, mods, summary: entry.summary });
  }

  if (unwaived.length > 0) {
    console.error('Unwaived Go vulnerabilities detected:');
    for (const item of unwaived) {
      console.error(`  - ${item.id} [${item.mods.join(', ')}]: ${item.summary}`);
    }
    process.exit(1);
  }
  const targetLabel = env.GOOS || process.platform;
  console.log(`govulncheck verified [${targetLabel}] (${configs[0].config.go_version || 'go'}, ${findings.size} reviewed vault-shamir-only advisories waived, 0 unwaived vulnerabilities).`);
}

main();
