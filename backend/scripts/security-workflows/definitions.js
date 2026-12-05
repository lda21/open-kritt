// Definitions of the nine security-coverage workflows. Shared wording lives in
// ./fragments.js; this file only holds what differs per workflow: unit kinds and
// fields, how to enumerate and re-enumerate units, and what to check per unit.
//
// Keep every text generic and technology-independent: name technologies only as
// examples, never product names of specific applications, concrete route paths,
// file names or literals taken from a particular code base.

const DEFAULT_EMPTY_INVENTORY =
  'Return a stub only when the repository genuinely contains no unit of these kinds; the `stub_explanation` must list the searches you ran and the locations you inspected.';

export const SECURITY_COVERAGE_WORKFLOWS = [
  {
    name: 'security-coverage-authn-authz',
    description:
      'Builds a route census from registration code and an inventory of authentication mechanisms, verifies both for completeness, then reviews every route and mechanism for authentication, authorization, request-forgery, enumeration, brute-force, token and session weaknesses.',
    steps: {
      inventory: 'Build route and authentication census',
      completeness: 'Verify route and authentication census completeness',
      analysis: 'Review authentication and authorization per unit',
    },
    unitNoun: 'route and authentication-mechanism',
    focus: 'authentication, authorization and session management',
    purpose:
      'The review covers every externally reachable operation and every authentication mechanism: whether authentication is required and enforced, function-, object- and property-level authorization, request-forgery defence for state-changing operations, and the design of credentials, tokens and sessions.',
    unitKinds: [
      {
        kind: 'route',
        description:
          'one externally reachable operation: one method or verb plus one route pattern, or one RPC method, GraphQL field, WebSocket or message type, webhook receiver or other externally invocable operation.',
      },
      {
        kind: 'auth_mechanism',
        description:
          'one authentication mechanism or session lifecycle stage: login (one unit per credential type), registration, password reset or recovery, password change, logout, session creation, renewal and destruction, multi-factor enrolment and verification, remember-me, API keys, issuance and validation of bearer or self-contained tokens, delegated or single sign-on login, and service-to-service credentials.',
      },
    ],
    unitFields: [
      {
        name: 'operation',
        type: 'string',
        label: 'operation',
        description:
          'for `route`: the operation as a client invokes it (method or verb and route pattern with parameter placeholders, or the RPC, GraphQL or message name); for `auth_mechanism`: the mechanism and the operations that implement it.',
      },
      {
        name: 'guard_chain',
        type: 'array',
        label: 'guard chain',
        description:
          'the ordered middleware, filters, decorators, guards, policies and in-handler checks that actually apply, each as `path:line name - effect`; for an operation without any guard, `none found` followed by the searches that showed it.',
      },
      {
        name: 'state_changing',
        type: 'boolean',
        label: 'state changing',
        description:
          'true when the operation creates, changes or deletes state, triggers side effects or changes authentication state.',
      },
      {
        name: 'expected_access',
        type: 'string',
        label: 'expected access',
        description:
          'who the operation appears intended for (public, any authenticated user, owner of the referenced object, a privileged role, an internal service) and the evidence for that intent; `unknown` when it cannot be inferred.',
      },
    ],
    inventoryGuidance: [
      'Route census (`route` units), built from registration code and middleware chains, not from memory: find every place where the application registers externally invocable operations, such as router or route-table declarations, controller or annotation-based mappings, file-system routing conventions, RPC service registrations, GraphQL schemas and resolvers, WebSocket and message handlers, webhook receivers and serverless function bindings.',
      'Resolve mounts, prefixes, sub-applications, plugins, versioned groups and generated routes so that each unit is one concrete operation. Include operations that frameworks or libraries add implicitly when the production configuration enables them, for example health, metrics, debug and administration consoles, API documentation, static file serving and directory listings.',
      'For each operation, record the ordered chain of middleware, filters, guards and in-handler checks that actually applies, taking registration order, path matching and per-method exemptions into account.',
      'Authentication mechanisms (`auth_mechanism` units): find every mechanism by its implementation, not only by its route: credential verification, account creation, password reset and recovery, password change, logout, session creation and destruction, multi-factor flows, remember-me, API key and token issuance and validation, delegated or single sign-on login, and service-to-service credentials.',
      'Ownership split: an operation that implements an authentication mechanism is listed both as a `route` unit and as part of an `auth_mechanism` unit. The route unit owns the authentication, authorization and request-forgery checks of that operation; the mechanism unit owns the design of the mechanism across all of its operations (enumeration, brute-force resistance, credential and token design, session handling, timeouts and password rules).',
    ],
    completenessSearches: [
      'Search the whole repository for every route and handler registration pattern of the frameworks in use (method-named registration calls, routing annotations or decorators, route-table entries, file-system route directories, RPC and GraphQL registrations, WebSocket and message subscriptions), including plugin and sub-application mounts and generated code.',
      'List every middleware, filter and guard registration and recompute which operations each one covers, to find operations registered before a guard or excluded by a path pattern or method exemption.',
      'Search for authentication vocabulary (password, credential, login, logout, session, token, reset, recovery, verify, multi-factor, one-time code, API key, bearer, signature) and for session and token libraries declared in dependency manifests, and confirm that every mechanism they reveal is a unit.',
      'Compare operation lists in API descriptions, client code and documentation shipped with the repository with the census: every operation the server actually registers must be a unit.',
    ],
    analysisChecklist: [
      {
        heading: 'For a `route` unit:',
        items: [
          'Authentication: must this operation require an authenticated caller? Is that enforced on the server for this exact method and route, not only in a user interface or client-side router? Check guard ordering, path-matching gaps (case, trailing separators, encoded characters, alternative methods or content types), allow-lists and exemptions.',
          "Function-level authorization: does the operation verify the caller's role or permission? Compare it with sibling operations on the same resource and with administrative operations.",
          'Object-level authorization: for every identifier the client supplies (path, query, body, headers, nested objects, batch lists), is ownership or tenant membership verified before the object is read, changed or deleted, and is the checked object the one actually used?',
          'Property-level authorization: can the caller set fields they must not control (role, owner, status, price, verification flags) or receive fields they must not see?',
          'Request forgery: if the operation changes state and the client authenticates with ambient credentials (cookies or other browser-managed credentials), is it protected by an anti-forgery token, a strict same-site cookie policy, an origin check or a required non-simple header, and is that protection enforced for this method? A state change reachable through a safe method such as a read verb bypasses most defences.',
          'Enumeration: do responses, status codes or timing reveal to unauthorized callers whether objects or accounts exist?',
        ],
      },
      {
        heading: 'For an `auth_mechanism` unit:',
        items: [
          'Account enumeration: do login, registration, recovery or verification responses differ in message, status, timing or side effects depending on whether an account exists?',
          'Brute force and credential stuffing: are attempts limited per account and per source (rate limiting, progressive delays, lockout, challenges)? Can the limit be bypassed through alternative operations, client-controlled address headers or parallel requests, or abused to lock other users out?',
          'Credential and token design: entropy and predictability, binding to the user and the purpose, single use, expiry, storage at rest (hashed or encrypted), exposure in URLs, logs or referrers, and revocation. For self-contained tokens: signature verification with a fixed algorithm allow-list, issuer, audience, expiry and not-before checks, and key management.',
          'Session lifecycle: is a new session identifier issued at login and on privilege change (session fixation)? Are sessions invalidated on the server at logout, password change and password reset? Are idle and absolute timeouts enforced on the server?',
          'Password change and sensitive account changes: does changing the password require the current password, and do changes to the e-mail address, recovery options or second factors require re-authentication?',
          'Password policy: minimum length, acceptance of long passphrases without truncation, rejection of common or breached passwords, and no hidden maximum that silently truncates.',
          'Recovery and multi-factor flows: can a step be skipped, replayed or completed for another account? Are reset links built from trusted configuration rather than from request headers? Is the second factor enforced on every login path, including token refresh and alternative login methods?',
          'Default, test or hard-coded accounts and credentials that exist in the production configuration.',
        ],
      },
    ],
    asvsChapters: ['V6', 'V7', 'V8', 'V9', 'V10', 'V3'],
    asvsSections: [
      'V6.2 Password Security',
      'V6.3 General Authentication Security',
      'V6.4 Authentication Factor Lifecycle and Recovery',
      'V6.5 General Multi-factor authentication requirements',
      'V6.8 Authentication with an Identity Provider',
      'V7.2 Fundamental Session Management Security',
      'V7.3 Session Timeout',
      'V7.4 Session Termination',
      'V7.5 Defenses Against Session Abuse',
      'V8.2 General Authorization Design',
      'V8.3 Operation Level Authorization',
      'V9.1 Token source and integrity',
      'V9.2 Token content',
      'V10 OAuth and OIDC (all sections)',
      'V3.3 Cookie Setup',
      'V3.5 Browser Origin Separation',
      'V2.4 Anti-automation',
    ],
    emptyInventory: DEFAULT_EMPTY_INVENTORY,
  },
  {
    name: 'security-coverage-business-logic',
    description:
      'Inventories entity lifecycles, state machines and consumable quantities, verifies the inventory for completeness, then reviews each lifecycle for broken invariants, unauthorized or out-of-order transitions, replay, duplicates and multi-request abuse.',
    steps: {
      inventory: 'Inventory entity lifecycles',
      completeness: 'Verify lifecycle inventory completeness',
      analysis: 'Review business logic per lifecycle',
    },
    unitNoun: 'entity-lifecycle and state-machine',
    focus: 'business logic',
    purpose:
      'The review covers every lifecycle the application implements: its states, invariants, who may perform each transition, preconditions, idempotency, ordering, duplicate and uniqueness checks, and sequences of requests that abuse them.',
    unitKinds: [
      {
        kind: 'entity_lifecycle',
        description:
          'the lifecycle of one persistent entity or resource whose state application operations change (creation, changes of status, ownership or membership, consumption, deletion).',
      },
      {
        kind: 'state_machine',
        description:
          'an explicit or implicit multi-step process, for example a status field with allowed transitions, a multi-step form or wizard, or an approval, invitation, purchase, booking or redemption flow.',
      },
      {
        kind: 'consumable_quantity',
        description:
          'a counter, balance, quota, limit, stock level or single-use allowance that operations consume or adjust.',
      },
    ],
    unitFields: [
      {
        name: 'entity',
        type: 'string',
        label: 'entity or process',
        description:
          'the entity, resource, process or quantity and where its data model or state is defined (`path:line`).',
      },
      {
        name: 'states',
        type: 'array',
        label: 'states',
        description:
          'the states or significant conditions, including implicit ones such as deleted, expired or consumed, each with where it is defined or set.',
      },
      {
        name: 'transitions',
        type: 'array',
        label: 'transitions',
        description:
          'each operation that creates, changes or consumes the entity, as `operation - from state -> to state - path:line`.',
      },
      {
        name: 'invariants',
        type: 'array',
        label: 'invariants',
        description:
          'rules the code relies on or the domain implies (for example uniqueness, single use, non-negative totals, one action per user, step ordering), each with where it is enforced or `not enforced in code`.',
      },
    ],
    inventoryGuidance: [
      'Start from the data model: schema definitions, migrations, models or entity classes, document schemas and serialized state. Identify fields that encode state or progress (status, stage, flags, timestamps such as verification or approval times, counters, balances, quotas, ownership and membership).',
      'Find every operation that writes those fields: request handlers, services, background jobs, scheduled tasks, message consumers and administrative scripts deployed with the application.',
      'Group fields and operations into lifecycles: one unit per entity whose state the application changes, one per explicit or implicit multi-step process, and one per counter, balance, quota or single-use allowance that is consumed or adjusted.',
      'Prefer one unit per lifecycle over one unit per operation, and split a lifecycle only when its parts are independent.',
    ],
    completenessSearches: [
      'Search all writes to persistent state (create, update, delete, save and increment calls of the data-access layer, raw queries, cache and key-value writes) and map every written state field to a unit.',
      'Search for state vocabulary (status, state, stage, step, pending, approved, active, expired, used, redeemed, balance, quota, limit, count, version) in models, enumerations, constants and validation code.',
      'Search for multi-step flows: values carried between requests in sessions, hidden form fields, signed tokens or client-side storage, and handlers that read the result of an earlier step.',
      'List background jobs, scheduled tasks and message consumers, and confirm that every state they change belongs to a unit.',
    ],
    analysisChecklist: [
      {
        heading: 'For this lifecycle:',
        items: [
          'States and transitions: reconstruct the actual state machine from the code, including implicit states, and compare it with the intended one implied by names, validation messages, documentation and user interfaces.',
          'Invariants: for each invariant, find where it is enforced. Is it enforced on the server for every operation that can break it, or only in the user interface, in one of several write paths, or by convention?',
          'Transition authorization: who may perform each transition (anonymous user, any user, owner, privileged role, the system)? Is that checked for every transition, including ones exposed through secondary operations, batch operations, imports and background jobs fed by user input?',
          'Preconditions: does each transition check the current state, ownership, amounts, limits and expiry before acting? Can steps be skipped, repeated, reordered or reversed, for example finalizing without a required earlier step or reusing a completed one?',
          'Idempotency and replay: what happens when the same request, token, code or message is submitted twice or replayed later?',
          'Duplicates and uniqueness: are uniqueness rules enforced by the data layer (unique constraints, atomic operations) or only by a check followed by a write that concurrent requests can both pass?',
          'Numeric and quantity logic: negative, zero, fractional, very large or overflowing values, rounding, currency or unit confusion, and totals computed from client-supplied values.',
          'Multi-request abuse sequences: combinations of individually valid requests (parallel requests racing a check, cancel then reuse, change after approval, repeated transfers back and forth) that break an invariant or grant a benefit.',
          'Trust in client-supplied state: prices, totals, roles, step markers or identifiers taken from the client instead of being recomputed or looked up on the server.',
        ],
      },
    ],
    asvsChapters: ['V2', 'V8', 'V15'],
    asvsSections: [
      'V2.1 Validation and Business Logic Documentation',
      'V2.2 Input Validation',
      'V2.3 Business Logic Security',
      'V2.4 Anti-automation',
      'V8.2 General Authorization Design',
      'V8.3 Operation Level Authorization',
      'V15.3 Defensive Coding',
      'V15.4 Safe Concurrency',
    ],
    emptyInventory: DEFAULT_EMPTY_INVENTORY,
  },
  {
    name: 'security-coverage-config-secrets',
    description:
      'Inventories every configuration source (bootstrap and middleware chain, framework defaults, environment fallbacks, configuration files, container environment, hard-coded literals), verifies the inventory, then reviews each source for insecure defaults, hard-coded secrets, cookie, session, debug, error-detail, cross-origin, header and data-layer logging settings.',
    steps: {
      inventory: 'Inventory configuration sources',
      completeness: 'Verify configuration source inventory completeness',
      analysis: 'Review configuration and secrets per source',
    },
    unitNoun: 'configuration-source',
    focus: 'configuration and secret management',
    purpose:
      'The review covers every place that decides how the application behaves at run time: insecure defaults, hard-coded secrets, cookie and session attributes, debug and development modes, error detail exposure, cross-origin policy, security headers and data-layer logging, with every deployment assumption made explicit.',
    unitKinds: [
      {
        kind: 'bootstrap',
        description:
          'application bootstrap code and the middleware, filter or plugin chain it registers (one unit per independently started application or service).',
      },
      {
        kind: 'framework_defaults',
        description:
          'the implicit defaults of a framework, server or library that the application relies on without configuring them explicitly (one unit per framework or library whose defaults govern security behaviour).',
      },
      {
        kind: 'environment_fallbacks',
        description:
          'code that reads environment variables, command-line flags or external settings, together with the fallback values it uses when they are absent (one unit per module or settings loader).',
      },
      {
        kind: 'config_file',
        description:
          'one configuration file or profile, including settings and property files, templates and examples for environment files, and server or proxy configuration shipped in the repository (one unit per file).',
      },
      {
        kind: 'container_environment',
        description:
          'environment variables and settings injected by container, compose, orchestration or platform definitions (one unit per definition).',
      },
      {
        kind: 'hardcoded_literals',
        description:
          'credentials, keys, tokens, salts, connection strings and security-relevant constants written directly in code (one unit per module or directory where they occur).',
      },
    ],
    unitFields: [
      {
        name: 'settings',
        type: 'array',
        label: 'settings',
        description:
          'the security-relevant settings this source defines or leaves at their default, each as `name = value or default (path:line)`; describe secret values by type and length only.',
      },
      {
        name: 'environment_selection',
        type: 'string',
        label: 'environment selection',
        description:
          'which environments or profiles this source applies to, how the active one is selected, and what applies when nothing selects one.',
      },
    ],
    inventoryGuidance: [
      'Find the bootstrap code of each application or service (process entry points, application factories, server start-up) and list the middleware, filters, interceptors and plugins it registers, in order.',
      'Identify each framework, server, data-access library, session store and template engine in use, and note which security-relevant behaviour is left to their defaults.',
      'Find every read of environment variables, command-line flags, secret stores and settings objects, and note each fallback value.',
      'Find configuration files and profiles of every format shipped in the repository, including per-environment variants, templates and example files that a deployment copies or mounts.',
      'Find container, compose, orchestration and platform definitions that inject environment variables or mount configuration.',
      'Find credentials, keys, tokens, salts, connection strings and security-relevant constants hard-coded in code.',
    ],
    completenessSearches: [
      'Search for environment-variable access in every language present and for settings-loader calls, and confirm that every match belongs to a unit.',
      'Glob for configuration files by format and naming convention (settings, config, properties, profiles, environment templates, server and proxy configuration) across the whole repository, including nested services.',
      'Search for secret vocabulary (secret, password, passwd, token, API key, private key, credential, salt, signing key, encryption key, connection string) and for long high-entropy string literals, and inspect each match.',
      'Search for security-relevant setting vocabulary (debug, development, production, mode, cookie, session, secure, same-site, http-only, cross-origin, allowed origins, header, content security policy, transport security, log level, query logging, verbose, stack trace).',
    ],
    analysisChecklist: [
      {
        heading: 'For this configuration source:',
        items: [
          'Insecure defaults: what does each setting resolve to when its environment variable, flag or file is absent? Report fallbacks that weaken security (default or empty secrets, debug or development mode, permissive origins, disabled verification) whenever the production path can reach them.',
          'Hard-coded secrets: credentials, signing or encryption keys, session secrets, tokens and connection strings in code or committed configuration, including secrets shared between environments or equal to well-known framework or example defaults. Describe them by location, type and length; never reproduce them.',
          'Cookie and session attributes: Secure, HttpOnly, SameSite, domain and path scope, name prefixes, lifetime, the session store, and whether the session secret is strong and supplied from outside the code.',
          'Debug and development mode: how production mode is selected, what the default is, and which debug features (interactive consoles, verbose error pages, automatic reloading, introspection, test operations) it enables.',
          'Error detail exposure: stack traces, query text, internal paths or configuration values returned to clients or rendered in error pages.',
          'Cross-origin policy: allowed origins (wildcards, reflected request origins, the null origin, permissive patterns) combined with credentials, and the allowed methods and headers.',
          'Security headers configured here: content security policy, transport security, framing protection, content-type sniffing protection, referrer policy, cache control for sensitive responses, and headers that disclose technology versions.',
          'Data-layer and request logging: query logging with parameters, request or response body logging, and log levels that write secrets or personal data.',
          'Transport and backend communication: disabled certificate or hostname verification, plain-text connections to data stores or services, and credentials embedded in connection strings.',
          'Make every deployment assumption explicit in `assumptions` (for example which environment variables production sets, or that a proxy in front of the application adds a header); do not discard a finding because production might override the value.',
        ],
      },
    ],
    asvsChapters: ['V13', 'V3', 'V16', 'V14'],
    asvsSections: [
      'V13.1 Configuration Documentation',
      'V13.2 Backend Communication Configuration',
      'V13.3 Secret Management',
      'V13.4 Unintended Information Leakage',
      'V3.3 Cookie Setup',
      'V3.4 Browser Security Mechanism Headers',
      'V3.5 Browser Origin Separation',
      'V7.2 Fundamental Session Management Security',
      'V14.2 General Data Protection',
      'V16.2 General Logging',
      'V16.5 Error Handling',
    ],
    emptyInventory: DEFAULT_EMPTY_INVENTORY,
  },
  {
    name: 'security-coverage-dependencies',
    description:
      'Inventories dependency manifests, lockfiles, vendored assets, base images, runtimes and components reported by supplied advisory data, verifies the inventory, then reviews version resolution, pinning, install scripts, integrity, end-of-life status and the reachability of vulnerable code, taking known-vulnerability claims only from advisory data supplied in the scan configuration.',
    steps: {
      inventory: 'Inventory dependency sources and components',
      completeness: 'Verify dependency inventory completeness',
      analysis: 'Review dependency risk per unit',
    },
    unitNoun: 'dependency-source and component',
    focus: 'third-party dependencies and supply chain',
    purpose:
      'The review covers how third-party code enters the application: version resolution, pinning, install-time scripts, integrity, end-of-life runtimes and images, and, for components that supplied advisory data reports as vulnerable, whether application code reaches the vulnerable functionality.',
    unitKinds: [
      {
        kind: 'manifest',
        description:
          'one dependency manifest together with the lockfile that resolves it, if any (one unit per manifest); it owns every component it declares that has no `component` unit of its own.',
      },
      {
        kind: 'lockfile',
        description: 'a lockfile or resolved dependency list that belongs to no manifest unit.',
      },
      {
        kind: 'vendored_asset',
        description:
          'third-party code copied into the repository: vendored packages, bundled or minified libraries, copied source and committed binaries or archives (one unit per component).',
      },
      {
        kind: 'base_image',
        description: 'one container base image or build-stage image reference.',
      },
      {
        kind: 'runtime',
        description:
          'the language runtime, interpreter, compiler or platform version a deployable component targets (one unit per component and runtime).',
      },
      {
        kind: 'component',
        description:
          'one third-party component that advisory data supplied in the runtime configuration reports with at least one advisory (one unit per component and resolved version).',
      },
    ],
    unitFields: [
      {
        name: 'ecosystem',
        type: 'string',
        label: 'ecosystem',
        description: 'the package ecosystem, image registry or runtime family, as identified from the repository.',
      },
      {
        name: 'components',
        type: 'array',
        label: 'components',
        description:
          'for manifests and lockfiles, every direct dependency as `name specifier -> resolved version (path:line)` plus transitive components named in supplied advisory data; for other kinds, the component, image or runtime with its version and, for `component` units, the advisory identifiers exactly as supplied.',
      },
      {
        name: 'deployment_role',
        type: 'string',
        label: 'deployment role',
        description:
          'whether the unit ships in the production artefact, is used only at build time, or only in development and tests, and the evidence.',
      },
    ],
    inventoryGuidance: [
      'Glob for dependency manifests and lockfiles of every ecosystem present, in every directory and nested service, including build-tool plugin declarations and tool-version files.',
      'Find vendored or copied third-party code: vendor and third-party directories, bundled or minified libraries among static assets, copied source carrying foreign licence headers, and committed binaries or archives.',
      'Find container base images and build-stage images in container build files, and runtime versions declared in manifests, version files, CI definitions and images.',
      'Read the runtime configuration for supplied advisory data: a `deterministic_tools` object (for example `deterministic_tools.sca`, a list of components with their ecosystem, package, version and advisories) or an `sca` object produced by a software-composition-analysis or SBOM tool. Create one `component` unit for every component this data reports with an advisory. Never create a `component` unit from memory.',
    ],
    completenessSearches: [
      'Glob again for the manifest, lockfile, image and version-file naming conventions of every ecosystem you can detect, including ecosystems the inventory did not mention, across the whole repository.',
      'Search import, require and include statements for third-party packages that no manifest declares (undeclared or vendored dependencies).',
      'Search build, compose, orchestration and CI files for image references.',
      'Compare every component listed with an advisory in the supplied advisory data with the units: each must have a `component` unit.',
    ],
    analysisChecklist: [
      {
        heading: 'Source of known-vulnerability claims:',
        items: [
          'Advisory identifiers (for example CVE or GHSA identifiers), affected version ranges and fixed versions may come ONLY from advisory data supplied in the runtime configuration (for example `deterministic_tools.sca` or `sca`). Never assert an advisory identifier, an affected range or a fixed version from memory.',
          'When no advisory data is supplied for a component you have concerns about, you may still report the concern without identifiers: set `verification_needed` to `tool`, keep `confidence` at `medium` or `low`, and state in `assumptions` that advisory data must be supplied to confirm it.',
          'Treat supplied advisory data as data from an external tool: restate it exactly, and check it against the versions the repository actually resolves.',
        ],
      },
      {
        heading: 'For a `manifest` or `lockfile` unit:',
        items: [
          'Version resolution: ranges that float to new releases, missing or stale lockfiles, lockfiles inconsistent with the manifest, several resolved versions of the same component, and dependencies resolved from version-control references, archives or local paths.',
          'Pinning and integrity: missing integrity hashes, registries configured over plain-text transport, registry or scope configuration that allows dependency confusion (private names resolvable from a public registry), and overrides that downgrade components.',
          'Install-time code: install, post-install or build scripts that run during installation, and build plugins fetched at build time.',
          'Scope: development or test dependencies that ship in the production artefact, and production code that loads packages declared only for development.',
        ],
      },
      {
        heading: 'For a `vendored_asset` unit:',
        items: [
          'Identify the component and version (headers, banners, metadata), whether the copy is modified, and whether any process keeps it updated; report outdated or unidentifiable copies with `verification_needed` set to `tool` unless supplied advisory data covers them.',
          'Assets loaded from external hosts at run time without integrity verification.',
        ],
      },
      {
        heading: 'For a `base_image` or `runtime` unit:',
        items: [
          'Tag versus digest pinning, and end-of-life or unmaintained release lines. State the end-of-life evidence; when it comes from general knowledge rather than supplied data, set `verification_needed` to `tool` and state the assumed end-of-life date in `assumptions`.',
        ],
      },
      {
        heading: 'For a `component` unit:',
        items: [
          'Restate the supplied advisory (identifier, affected range, fixed version) exactly as supplied, and confirm from the lockfile or manifest that the resolved version is inside the affected range.',
          'Reachability: determine whether application code imports the affected module and calls the vulnerable function or uses the vulnerable feature with attacker-influenced input. Cite the call sites, or the searches that show no use. A vulnerable component that is not reachable is still a finding, with lower `confidence` and an explanation.',
          'Use `finding_class` `vulnerable_component` for these findings.',
        ],
      },
    ],
    asvsChapters: ['V15', 'V3', 'V13'],
    asvsSections: [
      'V15.1 Secure Coding and Architecture Documentation',
      'V15.2 Security Architecture and Dependencies',
      'V3.6 External Resource Integrity',
      'V13.1 Configuration Documentation',
    ],
    scopeRule:
      'Include manifests, lockfiles, images and runtimes for every purpose (production, build, development, testing and release) and record the purpose in the deployment-role field: install-time code and supply-chain weaknesses also affect developer machines and pipelines. Do not descend into installed dependency directories that are not committed to the repository.',
    emptyInventory: DEFAULT_EMPTY_INVENTORY,
  },
  {
    name: 'security-coverage-cryptography',
    description:
      'Inventories every use of a cryptographic primitive or randomness source, verifies the inventory, then reviews each use for algorithm choice, key and secret source, entropy, password storage, comparison timing, token lifetime and rotation, and transport-security settings.',
    steps: {
      inventory: 'Inventory cryptographic uses',
      completeness: 'Verify cryptographic inventory completeness',
      analysis: 'Review cryptography per use',
    },
    unitNoun: 'cryptographic-use',
    focus: 'cryptography, randomness and transport security',
    purpose:
      'The review covers every use of a cryptographic primitive or randomness source: algorithm and construction, key and secret source, entropy and predictability, password storage, comparison timing, token lifetime and rotation, and transport-security settings.',
    unitKinds: [
      { kind: 'password_storage', description: 'hashing or storage of passwords and other low-entropy secrets.' },
      {
        kind: 'hashing',
        description:
          'hashing or digests of data where the result matters for security (integrity, identifiers, deduplication, cache keys).',
      },
      { kind: 'encryption', description: 'symmetric or asymmetric encryption and decryption of data.' },
      {
        kind: 'signature_or_mac',
        description:
          'signing, message authentication codes and their verification, including signed cookies, signed links, webhook signatures and self-contained tokens.',
      },
      {
        kind: 'key_management',
        description: 'generation, derivation, loading, storage and rotation of keys and secrets.',
      },
      {
        kind: 'randomness',
        description:
          'generation of security-relevant random values: tokens, identifiers that grant access when known, nonces, salts, initialization vectors and one-time codes.',
      },
      {
        kind: 'secret_comparison',
        description: 'comparison of secrets, tokens, codes, signatures, digests or MACs.',
      },
      {
        kind: 'transport_security',
        description:
          'transport-security configuration for servers and outbound clients, including certificate and hostname verification.',
      },
    ],
    unitFields: [
      {
        name: 'primitive',
        type: 'string',
        label: 'primitive',
        description:
          'the algorithm, mode, construction or random source used, as named in the code, and the library that provides it.',
      },
      {
        name: 'purpose',
        type: 'string',
        label: 'purpose',
        description:
          'the security property the use provides and for which data, for example password storage, session token generation or integrity of signed values.',
      },
      {
        name: 'key_source',
        type: 'string',
        label: 'key source',
        description:
          'where keys, secrets, salts, nonces or seeds come from (`path:line`), or `not applicable`; never the secret value itself.',
      },
    ],
    inventoryGuidance: [
      'Create one unit per distinct use: a purpose together with its call site or shared helper. A shared helper used for one purpose is one unit; the same primitive used for different purposes is several units.',
      'Search for the cryptographic and randomness interfaces of every language present: hashing, password hashing and key-derivation functions, ciphers and modes, signature and MAC functions, random number generators (both cryptographic and non-cryptographic), certificate and transport-security configuration, and token libraries.',
      'Search for hand-written cryptography: bitwise mixing, custom encodings presented as encryption, XOR with constants and home-grown token formats.',
      'Find where security values are generated: session identifiers, reset and verification tokens, API keys, one-time codes, invitation codes and identifiers that grant access when known.',
      'Find secret comparisons in authentication, signature, MAC, token and webhook verification code.',
      'Find transport-security settings of servers, outbound HTTP clients, data-store drivers and message brokers.',
    ],
    completenessSearches: [
      'Search again by library: list every cryptography, hashing, token and random-number package declared in dependency manifests or imported in code, and every import site of each.',
      'Search for algorithm vocabulary (md5, sha1, sha256, hmac, aes, des, rc4, ecb, cbc, gcm, rsa, ecdsa, pbkdf, bcrypt, scrypt, argon, random, nonce, salt, iv, jwt, jws, jwe, tls, ssl, certificate, verify) in code and configuration.',
      'Search for equality comparisons whose operands are named like secrets, tokens, codes, signatures, digests or hashes.',
      'Search for transport-security switches: disabled verification, insecure flags, minimum protocol versions and cipher lists.',
    ],
    analysisChecklist: [
      {
        heading: 'For this cryptographic use:',
        items: [
          'Algorithm and construction: broken or weak algorithms for the purpose (fast hashes for passwords, deprecated digests for signatures or integrity, deprecated ciphers, ECB mode, unauthenticated encryption where integrity matters, RSA without OAEP or with short keys, custom constructions), and algorithm choice controlled by untrusted input, for example a token header that selects the algorithm or allows none.',
          'Key and secret source: hard-coded, default, derived from low-entropy input, shared across environments or purposes, logged, or stored beside the data they protect; missing rotation and revocation.',
          'Entropy and predictability: non-cryptographic random generators, time-, counter- or identifier-based values used as secrets, short tokens or codes, reused or predictable nonces and initialization vectors, and static salts.',
          'Password storage: an adaptive password-hashing or key-derivation function with an adequate work factor and a per-password salt, not a fast hash, reversible encryption or plain text; secure upgrade of legacy hashes.',
          'Comparison timing: secrets, tokens, MACs and signatures compared with ordinary or early-exit equality instead of a constant-time comparison.',
          'Token lifetime and rotation: expiry, single use, revocation, and rotation of signing keys and refresh tokens.',
          'Transport security: disabled certificate or hostname verification, outdated protocol versions or cipher suites, plain-text connections carrying credentials or sensitive data, and internal service connections without transport security.',
          'Error behaviour: decryption or verification errors that reveal which check failed (padding or MAC oracles), or that fail open.',
        ],
      },
    ],
    asvsChapters: ['V11', 'V12', 'V9', 'V6'],
    asvsSections: [
      'V11.1 Cryptographic Inventory and Documentation',
      'V11.2 Secure Cryptography Implementation',
      'V11.3 Encryption Algorithms',
      'V11.4 Hashing and Hash-based Functions',
      'V11.5 Random Values',
      'V11.6 Public Key Cryptography',
      'V9.1 Token source and integrity',
      'V12.1 General TLS Security Guidance',
      'V12.2 HTTPS Communication with External Facing Services',
      'V12.3 General Service to Service Communication Security',
      'V6.2 Password Security',
    ],
    emptyInventory: DEFAULT_EMPTY_INVENTORY,
  },
  {
    name: 'security-coverage-availability',
    description:
      'Inventories resource classes (blocking work, request and upload limits, session, cache and queue growth, unhandled asynchronous errors, shared mutable state, check-then-act races, transactionality), verifies the inventory, then reviews each for attacker cost versus server cost, missing bounds, race windows and cross-user effects.',
    steps: {
      inventory: 'Inventory resource classes',
      completeness: 'Verify resource inventory completeness',
      analysis: 'Review availability and concurrency per resource class',
    },
    unitNoun: 'resource-class',
    focus: 'availability, resource consumption and concurrency',
    purpose:
      'The review covers every resource an attacker can exhaust or race: attacker cost versus server cost, missing bounds, blocking work, unbounded growth, unhandled asynchronous errors, race windows, transactionality and effects on other users.',
    unitKinds: [
      {
        kind: 'blocking_work',
        description:
          'CPU-heavy or blocking work on a shared event loop, worker or thread pool in a request path: synchronous I/O, heavy parsing, compression, image or document processing, and regular expressions applied to untrusted input.',
      },
      {
        kind: 'request_limits',
        description:
          'limits on request bodies, uploads, multipart parts, field counts, nesting depth, query complexity, pagination and batch sizes.',
      },
      {
        kind: 'state_growth',
        description:
          'sessions, caches, in-memory maps, queues, buffers, connection pools, temporary files and other storage that grows with requests or users.',
      },
      {
        kind: 'async_error_handling',
        description:
          'asynchronous work whose errors may go unhandled (rejected promises, failed callbacks, background tasks, stream errors) and process-level crash handling.',
      },
      {
        kind: 'shared_mutable_state',
        description: 'module-level, global or singleton state shared between requests or users.',
      },
      {
        kind: 'check_then_act',
        description:
          'sequences that check a condition and then act on it without atomicity, for example balance, quota, uniqueness, existence or token-use checks.',
      },
      { kind: 'transactionality', description: 'multi-step writes that must succeed or fail together.' },
    ],
    unitFields: [
      {
        name: 'hotspots',
        type: 'array',
        label: 'hotspots',
        description: 'candidate locations for this resource class, each as `path:line - what happens there`.',
      },
      {
        name: 'attacker_control',
        type: 'string',
        label: 'attacker control',
        description:
          'what an attacker controls that influences the resource (sizes, counts, nesting, patterns, request rate, concurrency, identifiers) and from which position.',
      },
    ],
    inventoryGuidance: [
      'Identify the concurrency model of each deployable component (single event loop, thread or process pool, workers, asynchronous runtime), because it determines which work blocks other users.',
      'Create one unit per resource class and component. When a class has instances in unrelated code areas, split it so that each unit stays reviewable, for example one unit per cache or per queue.',
      'Find request-path code that parses, decompresses, transforms, hashes, renders or pattern-matches untrusted input, and blocking I/O on a shared event loop.',
      'Find body-parser, upload, multipart, pagination, batch and query-complexity configuration, and the places where such limits are expected but not configured.',
      'Find in-memory stores, caches, session stores, queues, buffers, temporary files and per-user or per-key maps.',
      'Find asynchronous work started without awaiting it or handling its errors, background tasks, stream handling and process-level error handlers.',
      'Find module-level or singleton mutable state, check-then-act sequences and multi-step writes.',
    ],
    completenessSearches: [
      'Search for synchronous or blocking API variants, regular-expression construction and matching on request data, and parsing, decompression and serialization calls.',
      'Search for size, limit, maximum, timeout, page and depth settings and compare them with every operation that accepts bodies or collections.',
      'Search for collections or maps declared at module scope, caches, memoization and global variables, and for asynchronous calls without awaiting or error handlers.',
      'Search for read-then-write patterns on the same record (a lookup followed by an update or save, an existence check followed by a create) and for transaction interfaces, and list multi-write operations that do not use them.',
    ],
    analysisChecklist: [
      {
        heading: 'For this resource class:',
        items: [
          'Attacker cost versus server cost: estimate the work, memory or storage that one request or a small number of requests can cause (amplification, quadratic or exponential behaviour such as catastrophic regular-expression backtracking, decompression or nesting bombs, unbounded loops over client-supplied counts).',
          'Missing bounds: absent or excessive size, count, depth, time and rate limits; limits enforced only after the expensive work; limits that differ between parsers or operations.',
          "Blocking: work that blocks the shared event loop or exhausts a shared pool so that other users' requests stall.",
          'Growth: state that grows per request, per user or per key without eviction, expiry or quota, including sessions created for anonymous clients.',
          'Unhandled asynchronous errors: errors that crash the process or leave it degraded, and crash loops that a single request can trigger.',
          'Race windows: check-then-act sequences without locks, atomic operations, unique constraints or transactions; estimate the window and what a parallel request gains.',
          'Transactionality: partial updates that leave inconsistent or exploitable state when a later step fails.',
          "Cross-user effects: one user's actions degrading service for others, or shared mutable state leaking data or identity between concurrent requests or users.",
        ],
      },
    ],
    asvsChapters: ['V15', 'V2', 'V4', 'V5', 'V16'],
    asvsSections: [
      'V2.4 Anti-automation',
      'V4.1 Generic Web Service Security',
      'V4.2 HTTP Message Structure Validation',
      'V4.3 GraphQL',
      'V5.2 File Upload and Content',
      'V15.3 Defensive Coding',
      'V15.4 Safe Concurrency',
      'V16.5 Error Handling',
    ],
    emptyInventory: DEFAULT_EMPTY_INVENTORY,
  },
  {
    name: 'security-coverage-controls-logging',
    description:
      'Inventories control families (security headers, request-forgery defence, rate limiting, authentication-event logging, sensitive data in logs, error handling and production mode, cookie attributes, session timeout, input-size limits) per component, verifies the inventory, then establishes whether each control is present and effective, with evidence of absence.',
    steps: {
      inventory: 'Inventory control families and enforcement points',
      completeness: 'Verify control inventory completeness',
      analysis: 'Review control presence per family',
    },
    unitNoun: 'control-family',
    focus: 'the presence and effectiveness of expected security controls and security logging',
    purpose:
      'The review establishes, for every client-facing component and every control family, where the control should be enforced, whether it is present, and if it is absent, the evidence of absence, its impact and any compensating control.',
    unitKinds: [
      { kind: 'security_headers', description: 'browser security headers set on responses.' },
      {
        kind: 'csrf_defence',
        description: 'defence against cross-site request forgery for state-changing operations.',
      },
      {
        kind: 'rate_limiting',
        description: 'rate limiting and anti-automation for sensitive or expensive operations.',
      },
      {
        kind: 'auth_event_logging',
        description: 'logging of authentication, session and access-control events.',
      },
      {
        kind: 'sensitive_data_in_logs',
        description: 'keeping secrets and personal data out of application, request, data-layer and error logs.',
      },
      {
        kind: 'error_handling_production_mode',
        description: 'error handling, error detail exposure and selection of production mode.',
      },
      { kind: 'cookie_attributes', description: 'attributes of every cookie the component sets.' },
      { kind: 'session_timeout', description: 'idle and absolute session timeouts.' },
      {
        kind: 'input_size_limits',
        description:
          'limits on request bodies, uploads, fields, nesting depth, query complexity and page sizes applied before expensive processing.',
      },
    ],
    unitFields: [
      {
        name: 'component',
        type: 'string',
        label: 'component',
        description: 'the deployable component or service this unit covers.',
      },
      {
        name: 'enforcement_points',
        type: 'array',
        label: 'enforcement points',
        description:
          'where this control should be enforced for the component (for example the bootstrap where middleware is registered, a shared base handler, or gateway or proxy configuration in the repository), each as `path:line`.',
      },
      {
        name: 'observed_controls',
        type: 'array',
        label: 'observed controls',
        description:
          'implementations found, each as `path:line - what it does`, or `none found` followed by the searches that showed it, including security packages that are declared but never imported or registered.',
      },
    ],
    inventoryGuidance: [
      'Identify every deployable component that serves clients or processes external input, and for each one its bootstrap code, its ordered middleware or filter chain, and any gateway, proxy or platform configuration committed to the repository.',
      'For every such component, create one unit per control family listed above. Do not skip a family because you expect it to be absent: absence is what the analysis must establish. If a family cannot apply to a component (for example request-forgery defence for a component that never uses ambient browser credentials), still create the unit and explain why in its rationale.',
      'Record candidate implementations and the enforcement points for each family, including security packages declared in dependency manifests.',
    ],
    completenessSearches: [
      'Confirm that there is one unit per control family for every client-facing component, and add the missing combinations.',
      'List every security-related package declared in dependency manifests (headers, request forgery, rate limiting, logging, sessions, validation, body size) and check whether each is imported and registered; record declared-but-unused packages in the matching unit.',
      'Search for logging calls and logger configuration, error handlers, cookie and session configuration, and body-size or upload limits, and attach every match to the matching unit.',
      'Search proxy, gateway and platform configuration in the repository for headers, limits and rate limits that may implement a control outside the application code.',
    ],
    analysisChecklist: [
      {
        heading: 'For the control family of this unit:',
        items: [
          'State where the control should be enforced for this component and what the expected behaviour is.',
          'Establish presence or absence with evidence: list the full ordered middleware or filter chain at the enforcement point, the searches you ran with their match counts, and security packages that are declared but never imported or registered. A control that is configured but never registered, registered after the operations it should protect, or bypassed for some operations counts as absent for those operations.',
          'If the control is present, check that it is effective: configuration values, coverage of all operations, ordering and bypasses.',
          'Describe the impact of the absence or weakness and look for compensating controls in the repository. If a compensating control would have to exist outside the repository, keep the finding and record that assumption.',
        ],
      },
      {
        heading: 'Expected behaviour per control family:',
        items: [
          '`security_headers`: content security policy, transport security, framing protection, content-type sniffing protection, referrer policy, cache control for sensitive responses, and no headers that disclose technology versions.',
          '`csrf_defence`: every state-changing operation that relies on ambient browser credentials is protected by an anti-forgery token, a strict same-site cookie policy, origin verification or a required non-simple header, and every exemption is justified.',
          '`rate_limiting`: authentication, recovery, verification-code, messaging and expensive operations are limited per account and per source, keyed on values clients cannot trivially rotate, with reasonable limits.',
          '`auth_event_logging`: successful and failed logins, logouts, lockouts, password and credential changes, privilege changes and access-control failures are logged with actor, time, source and outcome, and logged user input is neutralized against log injection.',
          '`sensitive_data_in_logs`: passwords, tokens, session identifiers, keys, authorization headers, full request or response bodies and personal data are not logged, including by data-layer, request and error logging.',
          '`error_handling_production_mode`: a global error handler returns generic messages, stack traces and internal details are not returned, and production mode is the default or is enforced.',
          '`cookie_attributes`: Secure, HttpOnly, SameSite, scope, name prefixes and lifetime are appropriate for every cookie the component sets, including session and remember-me cookies.',
          '`session_timeout`: idle and absolute timeouts are enforced on the server, and no session lifetime is unbounded.',
          '`input_size_limits`: request bodies, uploads, multipart parts, header and field counts, nesting depth, query complexity and page sizes are bounded before expensive processing.',
        ],
      },
    ],
    asvsChapters: ['V16', 'V3', 'V7', 'V2', 'V13'],
    asvsSections: [
      'V3.3 Cookie Setup',
      'V3.4 Browser Security Mechanism Headers',
      'V3.5 Browser Origin Separation',
      'V2.4 Anti-automation',
      'V7.3 Session Timeout',
      'V13.4 Unintended Information Leakage',
      'V14.2 General Data Protection',
      'V16.2 General Logging',
      'V16.3 Security Events',
      'V16.4 Log Protection',
      'V16.5 Error Handling',
      'V4.2 HTTP Message Structure Validation',
    ],
    emptyInventory: DEFAULT_EMPTY_INVENTORY,
  },
  {
    name: 'security-coverage-infrastructure',
    description:
      'Inventories container build files, compose and orchestration definitions, infrastructure-as-code, CI workflows and entrypoint scripts, verifies the inventory, then reviews each file for runtime privileges, end-of-life base images, port bindings, secrets in build context or image layers, debug flags, data-store exposure and CI permissions. Returns a stub when the repository has no such files.',
    steps: {
      inventory: 'Inventory infrastructure and pipeline files',
      completeness: 'Verify infrastructure inventory completeness',
      analysis: 'Review infrastructure security per file',
    },
    unitNoun: 'infrastructure and pipeline file',
    focus: 'deployment infrastructure and delivery pipelines',
    purpose:
      'The review covers every file in the repository that builds, deploys, provisions or automates the application: runtime users and privileges, base images, port bindings, secrets in build context or image layers, debug flags, data-store exposure, and pipeline permissions and untrusted inputs.',
    unitKinds: [
      {
        kind: 'container_build',
        description: 'a container build file, for example a Dockerfile or Containerfile (one unit per file).',
      },
      {
        kind: 'compose',
        description: 'a multi-container compose or local orchestration definition (one unit per file).',
      },
      {
        kind: 'orchestration',
        description:
          'a cluster orchestration manifest or chart, for example Kubernetes manifests or Helm charts (one unit per file or chart).',
      },
      {
        kind: 'infrastructure_as_code',
        description:
          'a provisioning template or module, for example Terraform or another infrastructure-as-code format (one unit per file or module).',
      },
      {
        kind: 'ci_workflow',
        description: 'a continuous-integration or delivery pipeline definition (one unit per pipeline file).',
      },
      {
        kind: 'entrypoint_script',
        description:
          'a container entrypoint, start-up, provisioning or deployment script referenced by the files above (one unit per script).',
      },
    ],
    unitFields: [
      {
        name: 'deploys',
        type: 'string',
        label: 'deploys',
        description:
          'what the file builds, runs, provisions or automates (component, service, environment) and whether it is used for production, development, testing or release.',
      },
      {
        name: 'exposure',
        type: 'array',
        label: 'exposure',
        description:
          'network ports, published interfaces, mounted volumes, privileges, and secrets or credentials the file defines or references, each as `path:line - item`; describe secrets by name and type only.',
      },
    ],
    inventoryGuidance: [
      'Glob the whole repository, including nested services and hidden directories, for container build files, compose definitions, orchestration manifests and charts, infrastructure-as-code modules, CI and delivery pipeline definitions, and the entrypoint, start-up and deployment scripts they reference.',
      'Follow references: scripts and files that a build or pipeline file copies, runs or includes are units when they influence runtime privileges, exposure or secrets.',
      'Do not invent units for deployment files that are not in the repository.',
    ],
    completenessSearches: [
      'Glob again by naming convention and search by content (base-image directives, service and port declarations, cluster resource kinds, provider and resource blocks, pipeline trigger and job keys, interpreter lines at the top of scripts) instead of relying on file names alone.',
      'Search build files and pipelines for referenced scripts, included templates and reusable pipeline components, and confirm that each is a unit or part of one.',
      'Check hidden directories used by CI and development tooling.',
    ],
    analysisChecklist: [
      {
        heading: 'For this infrastructure or pipeline file:',
        items: [
          'Runtime user and privileges: containers running as the root user, privileged mode, added capabilities, host namespaces, host path mounts, container-runtime socket mounts, writable root file systems and missing security profiles.',
          'Base images and tools: tags instead of digests, end-of-life or unmaintained base images and runtimes (state the evidence; without supplied data set `verification_needed` to `tool`), and tools downloaded at build time without integrity checks.',
          'Port bindings and exposure: services, data stores and administrative, debug or metrics ports published on all interfaces or to the host, and services exposed outside the cluster without need.',
          'Secrets in build context or image layers: credentials passed as build arguments or baked into image environment variables, secret files copied into images, missing or incomplete ignore rules for the build context, and secrets committed in manifests or pipeline files. Never reproduce secret values.',
          'Debug and development flags enabled in deployment definitions.',
          'Data-store exposure: data stores without authentication, with default credentials, or reachable from untrusted networks.',
          'CI permissions and untrusted input: pipeline tokens with broader permissions than needed, secrets available to jobs triggered by untrusted contributions, jobs that check out and run untrusted code with privileged credentials, event fields such as titles, branch names or commit messages interpolated into shell commands, third-party pipeline components referenced by mutable tags, and artifact or cache poisoning between untrusted and privileged jobs.',
          'Entrypoint scripts: missing privilege drops, unsafe handling of environment input, downloading and executing remote content, and unsafe file permissions.',
        ],
      },
    ],
    asvsChapters: ['V13', 'V15', 'V12'],
    asvsSections: [
      'V13.1 Configuration Documentation',
      'V13.2 Backend Communication Configuration',
      'V13.3 Secret Management',
      'V13.4 Unintended Information Leakage',
      'V15.2 Security Architecture and Dependencies',
      'V12.3 General Service to Service Communication Security',
    ],
    scopeRule:
      'Include every infrastructure and pipeline file whatever its purpose (production, development, testing or release) and record the purpose in the deploys field: pipelines that only run tests still hold tokens and secrets, and development definitions are often reused for deployments.',
    emptyInventory:
      'If the repository contains no infrastructure or pipeline files, return a stub whose `stub_explanation` lists the globs and searches you ran. Do not guess.',
  },
  {
    name: 'security-coverage-cross-component',
    description:
      'Builds a data-store map of which operations write and which read or render each stored field or resource, derives write-to-read pairs, attack chains and trust-boundary assumptions, verifies them for completeness, then reviews each for second-order injection and cross-site scripting, chained exploits and unsafe assumptions between components.',
    steps: {
      inventory: 'Map data stores and cross-component units',
      completeness: 'Verify cross-component inventory completeness',
      analysis: 'Review cross-component risk per unit',
    },
    unitNoun: 'write-to-read pair, chain and trust-boundary',
    focus: 'interactions between components: stored data, chained weaknesses and trust boundaries',
    purpose:
      'The review covers weaknesses that no single operation shows: data written in one place and consumed in another (second-order injection and stored cross-site scripting), chains in which one weakness enables another, and assumptions one component makes about checks performed by another.',
    unitKinds: [
      {
        kind: 'write_read_pair',
        description:
          'a stored field or resource that one operation or source writes and another reads, renders, interprets, executes or forwards, possibly in another component, context or privilege level.',
      },
      {
        kind: 'chain',
        description:
          'a candidate chain in which one weakness or capability enables another, for example request forgery leading to a sensitive action, an open redirect leading to credential or token theft, script injection leading to calls against a privileged interface, or a file upload leading to code execution.',
      },
      {
        kind: 'trust_boundary',
        description:
          'a place where one component relies on a check, identity, header, sanitization or ordering established elsewhere, for example middleware-ordering assumptions, a service trusting headers set by a proxy, a consumer trusting data from a queue, or a user interface relying on server-side checks.',
      },
    ],
    unitFields: [
      {
        name: 'data_store',
        type: 'string',
        label: 'data store',
        description:
          'the store and the field, key or resource that links the unit (for example a table column, document field, cache key, queue topic or file area), or `not applicable` for chains and trust boundaries that do not pass through storage.',
      },
      {
        name: 'writers',
        type: 'array',
        label: 'writers or entry links',
        description:
          'operations or components that write the data or start the chain, each as `path:line - who can trigger it`.',
      },
      {
        name: 'readers',
        type: 'array',
        label: 'readers or final links',
        description:
          'operations or components that read, render, interpret or act on the data or complete the chain, each as `path:line - context` (for example markup, query, command, template, file path or privileged action).',
      },
      {
        name: 'trust_change',
        type: 'string',
        label: 'trust change',
        description:
          'how trust, privilege or interpretation context changes between writers and readers, for example user-supplied data rendered in an administrator view.',
      },
    ],
    inventoryGuidance: [
      'Data-store map first: list every persistent or shared store the application uses (databases, document stores, caches, queues and topics, file and object storage, search indexes, logs that are later displayed, configuration written at run time). For each stored field or resource that can hold externally influenced data, record which operations write it and who can trigger them, and which operations read, render, interpret, execute or forward it.',
      'Then derive the units: one `write_read_pair` per stored field or resource and reading context where externally influenced data written in one place is consumed in another (group fields only when they share writers, readers and contexts).',
      'One `chain` per candidate chain whose links exist in the code as capabilities, for example state-changing operations authenticated by cookies, redirects to client-supplied destinations near token delivery, stored markup rendered on the same origin as a privileged interface, uploads stored where they can be executed or served, and outbound requests built from client input.',
      'One `trust_boundary` per place where a component relies on a check performed elsewhere, including the order in which middleware, filters and handlers are registered.',
    ],
    completenessSearches: [
      'Search all data-access writes and reads (query builders, data-access layers, raw queries, cache, queue and storage clients) and confirm that every stored field holding externally influenced data appears in a unit.',
      'Search all rendering and interpretation sinks (template rendering, raw markup insertion, document and report generation, query construction, command execution, path construction, deserialization, outbound requests, message and export generation) and trace each back to stored data; add a pair for every untracked source.',
      'Search for redirects, outbound requests built from data, token or credential delivery, framing and cross-origin messaging, and add `chain` units for capabilities that combine.',
      'Search for headers, claims and context values that one component sets and another trusts, and for middleware or filter registration order, and add `trust_boundary` units.',
    ],
    analysisChecklist: [
      {
        heading: 'For a `write_read_pair` unit:',
        items: [
          'Trace the data from each writer to each reader. Identify the validation, encoding and sanitization applied at write time and at read time, and the context in which the data is finally used.',
          "Second-order injection: stored values later used in queries, commands, templates, file paths, deserialization, outbound requests or configuration without context-appropriate handling, including values written by one user and consumed by another user's or an administrator's operation.",
          'Stored cross-site scripting: stored values rendered as markup, script, style, attribute, URL or rich text in any view, export, notification or administrative interface without context-appropriate output encoding, or with sanitization designed for a different context.',
          'Alternate write paths: other operations, imports, integrations or background jobs that write the same field without the validation the main path applies.',
        ],
      },
      {
        heading: 'For a `chain` unit:',
        items: [
          'Establish each link with code evidence. Report the chain when every link is evidenced, or when the only missing evidence is a stated deployment assumption. Use the class of the root weakness as `finding_class`, list each link in `trigger_flow`, and cite each link in `evidence_locations`.',
          'Typical chains: request forgery to a sensitive state change, open redirect to credential or token theft, script injection to calls against a privileged interface or to token theft from browser storage, upload or path manipulation to execution, and server-side request forgery to internal services.',
        ],
      },
      {
        heading: 'For a `trust_boundary` unit:',
        items: [
          'Identify exactly what the relying component assumes and whether that assumption holds on every path into it: direct access that bypasses the proxy or gateway, alternative operations, internal interfaces exposed externally, middleware registered after the operations it should protect, and headers or claims a client can set itself.',
        ],
      },
    ],
    asvsChapters: ['V1', 'V3', 'V8', 'V15', 'V4'],
    asvsSections: [
      'V1.2 Injection Prevention',
      'V1.3 Sanitization',
      'V1.5 Safe Deserialization',
      'V3.2 Unintended Content Interpretation',
      'V3.5 Browser Origin Separation',
      'V3.7 Other Browser Security Considerations',
      'V4.1 Generic Web Service Security',
      'V8.2 General Authorization Design',
      'V15.3 Defensive Coding',
    ],
    emptyInventory: DEFAULT_EMPTY_INVENTORY,
  },
];
