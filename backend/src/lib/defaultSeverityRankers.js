import { prisma } from '../db.js';

export const DEFAULT_SEVERITY_RANKERS = [
  {
    name: 'Blockchain security triage',
    description: 'A conservative production-impact ranker suitable for a first scan.',
    content: `Rank only findings with a concrete, externally reachable production trigger.

- Critical: consensus or integrity corruption, network-wide persistent outage, or unauthorized asset creation, destruction, or theft.
- High: realistic remote input causing a prolonged service outage, consensus safety/liveness failure, authentication bypass, or substantial asset impact.
- Medium: bounded availability, authorization, or integrity impact with meaningful prerequisites or limited blast radius.
- Low: defense-in-depth issues with a concrete but minor production impact.
- Informational: hardening opportunities without demonstrated security impact.

Prefer end-to-end evidence, reachable default or supplied configuration, and reproducible triggers. Demote theoretical, test-only, privileged-local, brute-force, race-dependent, non-default, and unverified findings. Rank likely false positives last.`,
  },
  {
    name: 'Neutral application security severity',
    description:
      'Category-agnostic severity levels for vulnerabilities, missing controls, insecure configurations, and vulnerable components.',
    mode: 'neutral',
    content: `Rate every finding on one scale by its realistic impact and likelihood in this application, whatever its class: vulnerability, missing control, insecure configuration, or vulnerable component.

- Critical: unauthenticated remote code execution, full compromise of the application's data or host, or authentication bypass that reaches every account.
- High: authentication or authorization bypass, account takeover, privilege escalation, or exposure or tampering of sensitive data at scale. This includes missing or misconfigured controls that directly enable these outcomes, such as a hard-coded secret that signs session tokens or an authorization check that is disabled.
- Medium: meaningful impact on other users' data or on the application's integrity or availability that needs notable preconditions, such as an authenticated attacker, victim interaction, or a specific deployment; or an important missing control that by itself enables such an attack, such as no CSRF defence on actions that change credentials, data, or privileges, or no brute-force protection on authentication.
- Low: limited impact, or a hardening gap with a concrete but minor consequence, such as missing security headers, verbose error messages, security events that are not logged, insecure cookie attributes when TLS is otherwise enforced, CSRF on actions with little security effect such as signing in or out, disclosure that helps an attacker only indirectly such as whether an account exists, or a defence-in-depth gap that needs another flaw this codebase does not have.
- Informational: no demonstrated security impact, such as unreachable code, test-only code, or a likely false positive.

Rate a missing control or insecure configuration by what it concretely enables here, stating its preconditions and assumptions; do not dismiss it as hypothetical and do not inflate it. Rate a vulnerable component by what its affected functionality enables in this codebase; if that functionality is unreachable, rate it Low or Informational. Rate secrets and weak cryptography by what an attacker can actually do with them in this codebase. Network-position and deployment preconditions lower likelihood; on their own they never make a finding Informational. When two levels fit, choose the lower one unless the code demonstrates the higher impact: over-rating pushes the issues that matter down the triage order. Rank likely false positives last.`,
  },
];

export const DEFAULT_SEVERITY_RANKER_NAMES = DEFAULT_SEVERITY_RANKERS.map((ranker) => ranker.name);

export function isDefaultSeverityRankerName(name) {
  return DEFAULT_SEVERITY_RANKER_NAMES.includes(name);
}

export async function ensureDefaultSeverityRankers(client = prisma) {
  return client.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext('open-kritt-default-severity-rankers'))`;

    const installed = [];
    for (const ranker of DEFAULT_SEVERITY_RANKERS) {
      const existing = await tx.severityRanker.findFirst({
        where: { name: ranker.name },
        orderBy: { insertedAt: 'asc' },
        select: { id: true },
      });
      if (existing) continue;
      await tx.severityRanker.create({ data: ranker });
      installed.push(ranker.name);
    }
    return installed;
  });
}
