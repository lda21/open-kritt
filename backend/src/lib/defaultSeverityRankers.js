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
  {
    // Version 2 of the neutral ranker. Assessments score technical severity from
    // evidence: CVSS 4.0 base metrics (computed by the engine) where an attack is
    // evidenced, and the rubric below where CVSS does not apply. Version 1 above
    // stays unchanged so earlier scans and assessments remain reproducible.
    name: 'Neutral application security severity v2 (evidence-based CVSS 4.0)',
    description:
      'Evidence-based technical severity: CVSS 4.0 base scores computed by the engine for evidenced vulnerabilities, explicit rubric levels for missing controls, insecure configurations and unreachable components, with exploitability, confidence and business risk kept separate.',
    mode: 'neutral',
    scoring: 'cvss4_evidence',
    content: `Technical severity is decided from evidence, never from a finding's category name.

Vulnerabilities with enough evidence to describe a concrete attack are scored with CVSS 4.0 base metrics. Give every metric a one-line justification tied to evidence; the engine computes the score and the band (Critical 9.0-10.0, High 7.0-8.9, Medium 4.0-6.9, Low 0.1-3.9, None 0.0 reported as Informational). Score what the evidence shows:
- Attack Vector N and Privileges Required N when an anonymous network request reaches the flaw; Privileges Required L when any ordinary account is enough, including one anyone can register.
- Vulnerable system impact (VC/VI/VA) for the application the attacker reaches; subsequent system impact (SC/SI/SA) only for the database, host or other services the evidence shows the attack reaching.
- Remote code or OS command execution, deserialization that leads to code execution, and injection that gives full read and write access to the database normally mean VC:H/VI:H/VA:H; do not lower them without evidence of a limiting precondition.

Where CVSS does not apply, use these rubric levels and say why CVSS is not applicable:
- Critical: reserved for CVSS-scored findings and evidenced chains; never assigned by the rubric alone.
- High: an evidenced chain whose links are all confirmed, rated by the chain's impact (score the chain with CVSS when possible).
- Medium: a missing or misconfigured control that directly protects a sensitive action or credential and whose abuse is plausible here but not evidenced end to end, such as no anti-forgery protection on state-changing requests or no brute-force protection on authentication. A missing control never exceeds the attack it enables.
- Low: a hardening gap with a concrete but minor consequence (missing security headers, cookie attributes when TLS is enforced elsewhere, verbose errors without sensitive data, unlogged security events), a secret or default value that operators are expected to replace and that is not shown in use, or a vulnerable component whose affected functionality is not shown reachable.
- Informational: no demonstrated security effect, test-only or unreachable code, or a likely false positive.

Keep exploitability (attacker position, privileges, interaction, preconditions), confidence (strength of the evidence) and business risk (only from the supplied deployment context; unknown when none is given) separate from technical severity. A different level than the computed band needs a stated, evidence-based reason. Rate a cluster by its most severe member.`,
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
