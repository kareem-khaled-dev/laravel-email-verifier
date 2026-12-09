# Email Verification & Deliverability — Consolidated Literature Review

**Date:** 9 December 2026  
**Scope:** Pre-send mailbox existence and deliverability assessment, particularly before sending an account verification message.  
**Review type:** Exploratory technical literature and software landscape review.  
**Boundary:** This report inventories findings, mechanisms, advantages, limitations and open questions only. It does not propose a package architecture, implementation roadmap, scoring weights or sending policy.

## 1. Executive findings

- Syntax correctness, domain mail routing, mailbox existence, mailbox ownership, message acceptance and final delivery are distinct properties.
- A positive SMTP recipient response is not conclusive evidence of mailbox existence or final delivery; a negative response can reflect policy rather than an invalid address.
- Catch-all domains, deferred recipient validation, security gateways, temporary errors and anti-abuse controls create irreducible uncertainty in public pre-send checks.
- Hard bounces caused by nonexistent recipients are relevant to sender reputation, but reputation also depends on complaints, authentication, sending patterns and provider policies.
- Multiple tools may rely on the same underlying SMTP/DNS evidence; agreement between them is not necessarily independent confirmation.
- No universal, independently validated accuracy figure was established for the reviewed tools or providers.

## 2. Methodology and evidence status

The discussion covered GitHub, Packagist, public web searches, vendor documentation and developer posts on LinkedIn/DEV. A targeted source recheck for this report confirmed the SMTP standard, Gmail documentation, Reacher source/configuration and selected PHP/Go repositories. The broader inventory preserves leads from the earlier discussion; entries marked **lead** have not been independently revalidated in this final pass. Vendor capabilities are descriptions of publicly reported features, not evidence of internal implementation or measured accuracy. No controlled live mailbox tests, full repository audits, systematic academic database search or independent vendor benchmarking were performed.

## 3. Verification mechanisms

| Mechanism | Operation / evidence | Advantages | Limitations |
|---|---|---|---|
| Syntax validation | Parse address according to applicable RFC and application constraints | Fast; local; detects malformed input | Cannot establish existence; valid syntax may be unsupported by a provider |
| Normalization | Handle domain case, IDNA/Punycode and internationalized addresses | Consistent representation | Local-part rewriting is unsafe without provider-specific knowledge; SMTPUTF8 support varies |
| Typo detection | Compare against known domain spellings | Helps users correct common mistakes | Similar domains can be legitimate; suggestion is not proof |
| Provider-specific syntax | Apply documented address constraints | Detects some provider-specific invalid inputs | Aliases, legacy accounts and changing rules complicate interpretation |
| DNS domain lookup | Distinguish NXDOMAIN, no data and temporary failures | Eliminates some invalid domains | DNS failure may be transient; does not prove mailbox existence |
| MX lookup | Inspect advertised mail exchangers and priorities | Establishes routing evidence; helps identify provider | MX presence is not recipient acceptance; gateway may obscure backend |
| Implicit MX | If no MX exists, SMTP may use address records under RFC 5321 | Avoids incorrectly rejecting some legitimate domains | Host may not actually accept SMTP |
| Null MX | Explicit indication that domain does not accept mail (RFC 7505) | Strong negative domain-level evidence | Must distinguish from ordinary missing MX |
| SMTP recipient assessment | Observe recipient-stage acceptance/rejection without submitting message content | More direct evidence than DNS | Can be inconclusive, deferred, policy-based or affected by network identity |
| SMTP VRFY/EXPN | Protocol-level address/list verification commands | Explicit protocol semantics | Often disabled or restricted; 252 can indicate inability to verify |
| Catch-all assessment | Determine whether server accepts arbitrary recipients | Reveals why positive recipient responses may be unreliable | Cannot establish existence of the particular mailbox; behavior can vary |
| Mailbox status signals | Interpret provider responses relating to disabled/full accounts | Distinguishes some delivery failures from nonexistence | Status codes and meanings vary; may only appear after submission |
| Provider identification | Infer service from MX patterns and documented infrastructure | Enables contextual interpretation | Custom domains, relays and gateways can obscure provider |
| Authorized directory APIs | Query permitted organization/account records | Strong evidence within authorization scope | Not a public lookup for arbitrary Gmail/Outlook addresses; directory record is not delivery guarantee |
| OAuth / identity assertion | User grants access or presents verified identity claim | Evidence of control or identity within scope | Requires user participation; not a public mailbox-existence check |
| Disposable-domain lists | Match known temporary-email providers | Useful risk/context signal | Disposable mailbox can be real; lists become stale |
| Role/free-mail detection | Identify role addresses or free-mail domains | Useful segmentation | Neither establishes existence nor invalidity |
| Public data / Gravatar signals | Observe public references or profile associations | Supplemental historical/contextual evidence | Stale, incomplete, privacy-sensitive; absence means little |
| Historical successful delivery | Prior accepted or delivered messages | Empirical evidence for an address | Acceptance is not necessarily inbox delivery; account can change |
| Bounce history / suppression | Use prior delivery failure classifications | Strong evidence for certain recipient failures | Soft/policy bounces differ from nonexistent mailbox; stale evidence |
| Ownership challenge | Send confirmation link/code | Can establish current control | Requires sending first, outside the main pre-send objective |
| Commercial verification API | Outsource checks and classification | Operational convenience; additional vendor signals | Costs, data transfer/privacy, opaque methods and correlated errors |
| Statistical scoring / ML | Infer risk from observed features and labeled outcomes | May quantify uncertainty when calibrated | Label quality, drift, bias, dependence and calibration limitations |

### 3.1 SMTP response interpretation

| Response | Interpretation | Caveat |
|---|---|---|
| 250 | Acceptance at the current stage | Does not guarantee mailbox existence or delivery |
| 251 | Recipient recognized with forwarding indication | Does not establish a local mailbox |
| 252 | Cannot verify but may accept delivery | Indeterminate existence |
| 421 / 450 / 451 / 452 | Temporary failure or resource/policy condition | Not evidence of nonexistence by itself |
| 550 5.1.1 | Bad destination mailbox address; Gmail explicitly documents nonexistent recipient | Interpret provider and context |
| 550 5.2.1 | Mailbox disabled/not accepting messages | Not necessarily nonexistent |
| 5.2.2 | Mailbox full | Different from nonexistence |
| 550 5.7.1 | Security/policy rejection | Not a mailbox existence verdict |
| Timeout / connection refused | No conclusive application-level response | Network, firewall, rate limiting or server availability |

Standards: [RFC 5321 SMTP](https://www.rfc-editor.org/rfc/rfc5321.html), [RFC 5322 message format](https://www.rfc-editor.org/rfc/rfc5322), [RFC 3463 enhanced status codes](https://www.rfc-editor.org/rfc/rfc3463), [RFC 7505 Null MX](https://www.rfc-editor.org/rfc/rfc7505), [RFC 6531 SMTPUTF8](https://www.rfc-editor.org/rfc/rfc6531), [RFC 5890 IDNA](https://www.rfc-editor.org/rfc/rfc5890).

## 4. Provider-specific findings

| Provider / environment | Reported behavior / evidence | Limitations |
|---|---|---|
| Gmail | Official SMTP error catalog includes 550 5.1.1 for nonexistent accounts, as well as policy and authentication errors | No universal pre-send guarantee; behavior depends on context |
| Google Workspace | Google-hosted MX and organization-specific policies | Custom rules, aliases, groups and relays complicate inference |
| Outlook.com / Hotmail | Consumer Microsoft service; recipient/policy responses are context-dependent | No general public directory API for arbitrary recipients |
| Microsoft 365 | Directory-Based Edge Blocking can reject invalid recipients in supported configured environments | Depends on accepted-domain and directory configuration; not equivalent to Outlook.com behavior |
| Yahoo / AOL | SMTP error categories include temporary and policy-related failures | Public error catalog does not establish probe accuracy |
| Zoho / Proton | Identified as provider-specific research targets | No controlled behavior or provider-specific accuracy verified here |
| Proofpoint and other gateways | Security gateway may front downstream mail servers | Recipient validation can be performed or deferred at different layers |
| Custom SMTP | Behavior depends on MTA and configuration | Catch-all, aliases, greylisting and deferred checks vary |

References: [Gmail SMTP errors](https://support.google.com/mail/answer/3726730?hl=en), [Gmail sender guidelines](https://support.google.com/mail/answer/81126), [Microsoft DBEB](https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/use-directory-based-edge-blocking), [Yahoo sender resources](https://senders.yahooinc.com/). The latter provider references are research leads in this pass; no live comparative test was run.

## 5. Open-source landscape

**Rechecked** means repository/source documentation surfaced in the final search, not an audited implementation. **Lead** means carried from prior discussion for follow-up validation. Advantages and limitations are qualitative and do not imply measured comparative performance.

| Project | Language / type | Mechanisms or focus | Advantages | Limitations | Status |
|---|---|---|---|---|---|
| [Reacher](https://github.com/reacherhq/check-if-email-exists) | Rust, library/CLI/service | Syntax, DNS, SMTP, provider methods, miscellaneous checks | Self-hostable; structured results; configurable processing | Network restrictions; uncertain recipients; licensing and operations | Rechecked |
| [AfterShip email-verifier](https://github.com/AfterShip/email-verifier) | Go library | Email checks including SMTP, domain and disposable signals | Embeddable Go library; documentation of SMTP limitations | Port 25/timeouts; not native PHP | Rechecked |
| [Truemail](https://github.com/truemail-rb/truemail) | Ruby | Configurable syntax/MX/SMTP validation | Adjustable verification depth | SMTP ambiguity; Ruby dependency | Lead |
| [Truemail Go](https://github.com/truemail-rb/truemail-go) | Go | Configurable DNS/SMTP validation | Alternative implementation | Network restrictions and integration overhead | Lead |
| [py3-validate-email](https://github.com/reinhard-mueller/py3-validate-email) | Python | Syntax/DNS/SMTP and blacklist checks | Multi-stage checks | Network ambiguity; Python runtime | Lead |
| [Email Existence Checker](https://github.com/mertemr/email-existence-checker) | Python | Reported async SMTP, pooling and rate limiting | Relevant concurrency research | Claimed features and maintenance not rechecked | Lead |
| [OpenBounce](https://github.com/openbounce/openbounce) | JavaScript | Reported local/DNS/SMTP/catch-all checks | Potential self-hosted reference | Repository and implementation not rechecked | Lead |
| [Proxmail](https://github.com/azmaldev/Proxmail) | TypeScript | Reported self-hosted verification | Alternative runtime | Claims not independently verified | Lead |
| [Verifio](https://github.com/verifio-email/verifio) | Service | Reported self-hosted verification infrastructure | Operational research lead | Claims not independently verified | Lead |
| [Python email-validator](https://github.com/JoshData/python-email-validator) | Python | Syntax, normalization and optional DNS deliverability checks | Illustrates non-SMTP approach | Does not establish mailbox existence | Lead |
| [Egulias EmailValidator](https://github.com/egulias/EmailValidator) | PHP | RFC-oriented syntax and optional validation strategies | Established PHP ecosystem component | Not a general mailbox-existence engine | Lead |
| [badrshs/email-validator](https://github.com/badrshs/email-validator) | PHP / Laravel optional | Syntax, DNS, MX, recipient-stage SMTP | Native PHP | README notes coarse DNS failure distinction; SMTP limits | Rechecked |
| [zytzagoo/smtp-validate-email](https://github.com/zytzagoo/smtp-validate-email) | PHP | SMTP verification | Focused native library; documented local test setup | SMTP-specific limitations; no measured accuracy here | Rechecked |
| [aman00323/email-checker](https://github.com/aman00323/email-checker) | PHP/Laravel | Reported email checking | Ecosystem relevance | Exact feature set not rechecked | Lead |
| [shyim/check-if-email-exists](https://github.com/shyim/check-if-email-exists) | PHP | Reported mailbox checking | Native PHP research lead | Exact feature set not rechecked | Lead |
| [KalimeroMK/email-check](https://github.com/KalimeroMK/email-check) | PHP | Reported multilayer checks/caching | Relevant application integration | Exact feature set not rechecked | Lead |
| [moneo/laravel-reacher](https://github.com/moneo/laravel-reacher) | Laravel | Reacher integration; queued checks and commands | Laravel-facing developer experience | Relies on Reacher backend; inherits its limits | Rechecked |
| [apavliukov/laravel-email-smtp-validation](https://packagist.org/packages/apavliukov/laravel-email-smtp-validation) | Laravel | Reported SMTP validation wrapper | Framework integration | Feature set not rechecked | Lead |
| [g4t/email-rule](https://packagist.org/packages/g4t/email-rule) | Laravel | Reported validation rules | Framework integration | Feature set not rechecked | Lead |

Repository popularity, release recency, license compatibility, security review and production readiness were not exhaustively assessed. Names/links marked lead are not endorsements.

## 6. Reacher — reference architecture of the existing project

This section describes Reacher, not the proposed Laravel package. The public repository is a Rust monorepo with core library, CLI and HTTP backend; its older standalone backend repository points to the monorepo. The public materials describe syntax, mail routing, SMTP and miscellaneous evidence, provider-specific verification configuration, timeouts, structured outputs and self-hosted deployment. The OpenAPI specification distinguishes direct checks from queued processing and exposes throttling/concurrency controls. The source includes provider-specific verification methods, including Proofpoint-related SMTP handling. Earlier discussion also identified HTTP/browser-based methods; their exact current availability and behavior require a version-pinned audit. Such interfaces are not necessarily authorized public verification APIs and may change or be subject to privacy and use restrictions.

| Component / concept | Observed or reported role | Qualification |
|---|---|---|
| Core | Verification library and configuration | No exhaustive call-graph audit |
| CLI | Terminal entry point | Same underlying verification limitations |
| HTTP backend | REST interface, direct and queued endpoints | Operational dependency for remote consumers |
| Provider methods | Configurable provider-aware verification | Coverage is version-dependent |
| Result model | SMTP details and classification; safe/risky/invalid/unknown reported previously | Exact schema depends on version |
| Deployment | Docker/self-hosting, outbound SMTP port 25 | Cloud restrictions, network reputation and operating cost |
| Queue / concurrency | Backend controls processing rate and parallelism | Not proof of higher accuracy |
| Timeout / retries | Bound network operations and handle temporary issues | Retries do not resolve permanent uncertainty |
| Licensing | AGPL/commercial licensing discussed earlier | Verify exact revision and legal implications before reuse |

Primary sources: [README](https://github.com/reacherhq/check-if-email-exists/blob/master/README.md), [verification method source](https://github.com/reacherhq/check-if-email-exists/blob/master/core/src/smtp/verif_method.rs), [backend configuration](https://github.com/reacherhq/check-if-email-exists/blob/master/backend/backend_config.toml), [OpenAPI](https://github.com/reacherhq/check-if-email-exists/blob/master/backend/openapi.json), [installation](https://github.com/reacherhq/check-if-email-exists/blob/master/docs/self-hosting/install.md), [changelog](https://github.com/reacherhq/check-if-email-exists/blob/master/CHANGELOG.md).

## 7. Commercial landscape — reported features

The following are previously identified vendor leads. Their public feature descriptions are not a disclosure of proprietary algorithms, infrastructure or independently measured accuracy. Pricing and feature availability were not rechecked in this pass.

| Vendor | Reported capabilities | Advantages | Limitations |
|---|---|---|---|
| [ZeroBounce](https://www.zerobounce.net/) | Validation, risk categories, additional catch-all verification | Specialized classifications | Proprietary mechanisms; cost; coverage unverified |
| [NeverBounce](https://neverbounce.com/) | Real-time and bulk verification | Batch and application workflows | Opaque implementation; unknown results remain possible |
| [Hunter](https://hunter.io/) | Syntax/MX/SMTP, accept-all and public-source signals | Multiple evidence categories | Public references may be stale; correlated signals |
| [Kickbox](https://kickbox.com/) | Deliverability classification and Sendex score | Granular risk information | Score calibration not independently established |
| [Bouncer](https://www.usebouncer.com/) | Risk and catch-all assessment | Specialized difficult-address checks | Exact method and accuracy not independently established |
| [Emailable](https://emailable.com/) | Provider detection, scoring, retries | Operational handling of inconclusive checks | Latency, cost and proprietary classification |
| [Mailgun Validate](https://www.mailgun.com/) | Validation, risk and reason codes | Sending ecosystem integration | External dependency; data processing considerations |
| [Verifalia](https://verifalia.com/) | Standard/high/extreme verification quality levels | Different time/depth tradeoffs | Longer checks may cost more; no guarantee of certainty |

Common observations: staged verification, variable verification depth, retry handling, bulk vs real-time operation and structured risk categories. The actual provider-specific algorithms and independent accuracy comparisons remain unavailable here.

## 8. Developer posts and industry cases

These are leads preserved from the previous discussion, not independently rechecked studies. Treat any numerical claim as self-reported and do not use it as a benchmark.

| Source | Previously reported observation | Evidence limitation |
|---|---|---|
| [Ahmed Saleh / Rupt](https://www.linkedin.com/posts/ahmedmukbilsaleh_we-just-open-sourced-our-email-validation-activity-7390068762445713409-E_dm) | Open-sourcing an email validation service; reported substantial monthly volume | Volume and accuracy not independently verified |
| [Jay Feldman](https://www.linkedin.com/posts/dr-jay-feldman_leadgeneration-aiautomation-b2bmarketing-activity-7417577156924334080-msqm) | Reacher self-hosting on VPS/Docker; reported roughly $20 monthly cost and catch-all challenges | Cost is deployment-specific; no validated cost per check |
| [Kenil Sojitra](https://www.linkedin.com/posts/kenil-sojitra_emailverification-coldemail-leadgeneration-activity-7510560314816442369-VZ43) | Multiple signals for verification | Anecdotal, not controlled evidence |
| [MailForge / DEV](https://dev.to/mafzalkalwardev/building-mailforge-a-self-hosted-email-desk-for-verification-campaigns-and-a-unified-inbox-416l) | Verification within self-hosted email tooling | Feature and performance claims unverified |
| [No2bounce / Reacher acquisition announcement](https://www.linkedin.com/pulse/big-news-no2bounce-has-acquired-reacher-launched-fully-revamped-n01fc) | Reported commercial integration/acquisition | Announcement is not independent evidence of technical performance |

## 9. Infrastructure findings and operational constraints

| Topic | Finding / tradeoff |
|---|---|
| Network access | Direct server-to-server SMTP generally requires outbound TCP 25; submission ports 465/587 are not universal substitutes for destination MX access. |
| Hosting restrictions | Some cloud providers/ISPs restrict outbound SMTP; a blocked connection cannot classify recipient existence. |
| DNS | Resolver quality, caching, TTL, timeouts, IPv4/IPv6 and transient failures influence results. |
| Identity and reputation | Server policies can respond differently based on connection identity, IP reputation and DNS configuration. Probing itself may trigger abuse controls. |
| Rate limits / greylisting / tarpitting | Temporary or delayed responses increase latency and uncertainty; respect provider controls. |
| Concurrency and queues | Existing solutions use synchronous and asynchronous modes, bounded processing and retries; higher throughput does not imply better accuracy. |
| Caching | Can reduce duplicate work; stale records can misclassify changed accounts. |
| Security | User-supplied domains can resolve to internal or reserved network destinations; network access controls and SSRF risk are relevant. |
| Privacy | Email addresses can be personal data; external verification and historical storage raise consent, minimization and retention questions. |
| Cost | Self-hosted compute, DNS, operations, network and external API credits are distinct cost categories. No current comparative pricing established. |
| Sender reputation | Invalid-recipient bounces are only one factor; authentication, complaint rates, content and sending behavior also matter. |

## 10. Analytical concepts discussed (inventory only)

The following ideas were discussed as possible research concepts; none is selected, specified or recommended as the design of the user's package.

- Distinguishing mailbox existence, deliverability, ownership and sending recommendation as separate constructs.
- Evidence provenance, freshness, conflicting observations, reliability and dependence between signals.
- Rule-based reasoning, weighted scores, Bayesian inference, machine learning and cost-sensitive classification.
- Adaptive verification depth and uncertainty/unknown classifications.
- Existing implementation patterns: strategy-based verification, provider-specific configuration, dependency injection, staged execution, fail-fast behavior, structured errors, queues, retries, timeouts, caching and concurrency control.
- Existing Laravel integration patterns: validation rules, facades, DTOs, commands, events and asynchronous jobs (individual feature availability varies by repository).
- Deployment patterns observed or discussed: native libraries, standalone services, external APIs and self-hosted workers.

No architecture, interfaces, weights, thresholds, implementation order or package design is prescribed in this report.

## 11. Research gaps and evaluation dimensions

| Dimension | Unresolved question |
|---|---|
| Ground truth | How reliably can existence, ownership and actual delivery be labeled separately? |
| Provider coverage | How do methods perform across Gmail, Workspace, Outlook, Microsoft 365, Yahoo, AOL, Zoho, Proton and custom mail servers? |
| False acceptance | How often are nonexistent addresses classified as likely valid? |
| False rejection | How often are genuine recipients incorrectly rejected? |
| Abstention / coverage | What proportion remains unknown, and how does accuracy change with coverage? |
| Catch-all | What can be established without conflating server acceptance with individual mailbox existence? |
| Calibration | Are probability estimates empirically calibrated, including by provider? |
| Independence | Do multiple mechanisms provide new information or repeat correlated evidence? |
| Time sensitivity | How quickly do cached results and historical evidence become stale? |
| Operational impact | What are latency distributions, retry rates, throughput, cost and network reputation effects? |
| Actual outcome | Does pre-send checking reduce invalid-recipient hard bounces without excluding legitimate users? |
| Legal / privacy | Which mechanisms are permitted under relevant terms and authorized data processing? |
| Software quality | What are actual maintenance, licensing, test coverage and security characteristics of each project? |

A controlled evaluation would require authorized accounts and environments, explicit ground truth and provider-level reporting. None was conducted as part of this review. Academic literature remains a separate uncompleted search stream; RFCs are standards, repositories are software evidence, and social posts are practitioner evidence, not peer-reviewed studies.

## 12. Conclusion

The literature indicates that pre-send assessment is a partially observable problem. DNS and syntax can establish prerequisites; SMTP responses provide conditional server-level evidence; account ownership and actual delivery are different outcomes. Commercial and open-source solutions combine overlapping signals with different operational tradeoffs. Claims about accuracy, costs, provider-specific performance and the reduction of sender reputation risk remain unverified without empirical evaluation. This report deliberately ends at the findings and evidence inventory, before any solution design.
