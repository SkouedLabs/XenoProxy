# Functional test plan: XenoProxy

Source: the functional specification (a local document, not in the repository; f3e61f1 plus uncommitted working tree), docs/users-and-rights.md, docs/tlp-policy.md,
docs/api.md, CLAUDE.md, the route table. Updated: 2026-12-24.

Feature and criterion IDs are those of the functional specification, §10. The text in brackets names the document that details the feature.

Status: `planned`, `automated`, `manual`, `not tested` (reason in Exclusions). The run report holds the results.

## 1. Criteria
| Feature | Criterion | Test | Layer | Data |
|---|---|---|---|---|
| F-01 Observables (§1) | F-01-AC1 Each documented form is refanged and classified with the right type | FUN-F-01-1 | API | observables |
| F-01 | F-01-AC2 Loopback, link-local and RFC1918 targets are refused | FUN-F-01-2 | API | observables |
| F-02 Plugins (§2) | F-02-AC1 The catalogue lists analyzers, connectors and pivots with types and credential state | FUN-F-02-1 | API | - |
| F-02 | F-02-AC2 Every analyzer, connector and pivot named in §2 is registered | FUN-F-02-2 | API | - |
| F-02 | F-02-AC3 A provider failure fails its own report, never the job around it | FUN-F-02-3 | API | jobs |
| F-02 | F-02-AC4 Hostile plugin archives are refused | FUN-F-02-4 | API | archives |
| F-02 | F-02-AC5 A valid package installs, loads and uninstalls | FUN-F-02-5 | API | docs/plugin-example |
| F-03 Playbooks (§3) | F-03-AC1 Stock playbooks are provisioned, pivot ones disabled, none names a connector | FUN-F-03-1 | API | - |
| F-03 | F-03-AC2 Administrators create, change and delete their own; built-in ones cannot be deleted | FUN-F-03-2 | API | - |
| F-04 Configuration precedence (§4) | F-04-AC1 A user cannot override a non-overridable option | FUN-F-04-1 | API | - |
| F-05 Cache (§5) | F-05-AC1 A repeated observable is served from cache, force_rescan bypasses it | FUN-F-05-1 | API | jobs |
| F-06 Execution (§6) | F-06-AC1 Job status follows the report statuses | FUN-F-06-1 | API, DB | jobs |
| F-06 | F-06-AC2 A failed or skipped report can be retried alone; a successful one cannot | FUN-F-06-2 | API | jobs |
| F-06 | F-06-AC3 A finished job cannot be killed | FUN-F-06-3 | API | jobs |
| F-06 | F-06-AC4 A running job is stopped as KILLED or keeps finished reports | FUN-F-06-4 | API | - |
| F-07 Access (§7) | F-07-AC1 The two roles have exactly the documented permissions | FUN-F-07-1 | API | users |
| F-07 | F-07-AC2 Jobs record requested_by and origin | FUN-F-07-2 | API | jobs |
| F-07 | F-07-AC3 OIDC with PKCE signs users in and maps groups | FUN-F-07-3 | SSO | identities |
| F-07 | F-07-AC4 An administrator is told about a sign-in from an unknown address or browser | FUN-F-07-4 | API | users |
| F-08 Interface (§8) | F-08-AC1 New scan: live type detection, submission, job page | FUN-F-08-1 | UI | - |
| F-08 | F-08-AC2 Jobs: filters and pagination held in the URL | FUN-F-08-2 | UI | jobs |
| F-08 | F-08-AC3 Every page renders for the roles that see it | FUN-F-08-3 | UI | jobs |
| F-08 | F-08-AC4 A dialog warns two minutes before the session ends and offers to stay signed in | FUN-F-08-4 | UI | - |
| F-08 | F-08-AC5 Leaving a modified settings form asks for confirmation | FUN-F-08-5 | UI | - |
| F-09 API (§9) | F-09-AC1 Same Idempotency-Key and body creates one job | FUN-F-09-1 | API | - |
| F-09 | F-09-AC2 A personal token authenticates scripts | FUN-F-09-2 | API | - |
| F-09 | F-09-AC3 JSON and Markdown export of a job | FUN-F-09-3 | API | jobs |
| F-10 TLP (docs/tlp-policy.md) | F-10-AC1 A plugin capped below the job's level is skipped with its reason | FUN-F-10-1 | API | jobs |
| F-10 | F-10-AC2 AMBER and RED jobs are visible to the submitter's groups and administrators only | FUN-F-10-2 | API | users |
| F-11 File analysis (CLAUDE phase 4) | F-11-AC1 A submitted file is hashed and read by the local analyzers | FUN-F-11-1 | API | files |
| F-12 Public submission (docs/api.md) | F-12-AC1 404 while off, 201 while on, bounded view, 10 per hour | FUN-F-12-1 | API | - |
| F-13 IOC, blocklists, TAXII (CLAUDE phase 5) | F-13-AC1 Feeds answer in the documented format and never hold TLP RED data | FUN-F-13-1 | API | jobs |
| F-14 LDAP (docs) | F-14-AC1 Directory users sign in over verified TLS and groups map | FUN-F-14-1 | SSO | identities |
| F-15 MCP (docs/api.md) | F-15-AC1 Off by default; tools follow the caller's rights | FUN-F-15-1 | API | - |
| F-16 Investigations (no document) | F-16-AC1 Hidden and 404 while the switch is off | FUN-F-16-1 | API, UI | - |
| F-16 | F-16-AC2 Node, relation, note, task, flow and kind lifecycles | FUN-F-16-2 | API | case |
| F-16 | F-16-AC3 A case is visible to its owner and members only | FUN-F-16-3 | API | users |
| F-17 Audit and settings (docs) | F-17-AC1 Sensitive actions are audited and the chain verifies | FUN-F-17-1 | API, DB | - |
| F-17 | F-17-AC2 Configuration export holds no credential | FUN-F-17-2 | API | - |

## 2. Operations × roles
| Operation | Route | admin | analyst | anonymous |
|---|---|---|---|---|
| Submit, read, tag, export a job | /api/v1/jobs* | allow | allow | 401 |
| Own API tokens and plugin options | /api/v1/auth/api-keys, /api/v1/me/* | allow | allow | 401 |
| Plugin catalogue and playbooks (read) | /api/v1/plugins, /playbooks | allow | allow | 401 |
| Plugin configuration, credentials, playbooks (write) | /api/v1/admin/* | allow | 403 | 401 |
| Users, groups, settings, audit, packages | /api/v1/admin/* | allow | 403 | 401 |

Every route of the OpenAPI document is called as anonymous and, for /admin, as analyst (AZ-01, AZ-05).

## 3. Data variations
| Input | Values tested |
|---|---|
| observable value | empty, spaces, 10 000 characters, NUL and CR/LF, emoji, right-to-left, markup, defanged forms |
| tags | none, one, markup, over-long, over the maximum count, duplicates |
| page, page_size | 0, 1, 100, 101, -1, beyond last, text |
| username and password | 11 and 12 characters, common password, 64 and more, Unicode |
| investigation title, node value, note body | empty, maximum, one over, Unicode, markup |

## 4. State transitions
| From | Action | Expected |
|---|---|---|
| PENDING or RUNNING | kill | KILLED, or finished reports kept |
| SUCCESS, PARTIAL_FAILURE, FAILED | kill | refused |
| report SUCCESS | retry | refused |
| report FAILED or SKIPPED | retry | re-armed |
| built-in playbook | delete | refused |
| last administrator | demote, deactivate, delete | refused |

## 5. Error paths
Database stopped, queue stopped, OIDC provider stopped, directory stopped, provider unreachable (the qa stack has no Internet route),
malformed JSON, wrong content type, body over the limit, invalid configuration at start.

## 6. User journeys
| Journey | Checked in API | Checked in database |
|---|---|---|
| Sign in, submit a scan, open the job, export it | GET /jobs/{id} | jobs row |
| Create an investigation, add a node | GET /investigations/{id}/graph | node row |
| Administrator changes a setting | GET /admin/settings | setting and audit rows |

## 7. Lists
Jobs: page 1, middle, last, beyond last; order asc and desc; filters type, status, verdict, tlp, tag, search, requested_by,
compared with the equivalent SQL query, on more than one page of rows.

## 8. Datasets
Synthetic only: RFC 5737 addresses where the product accepts them, `example.com` names, generated files, generated accounts
(`qa-analyst-a`, `qa-analyst-b`, `qa-lock`), seeded through the API.

## 9. Exclusions
| Item | Reason |
|---|---|
| Live answers from OSINT providers | The qa stack has no Internet route and no provider keys: covered by the backend suite's mocks only |
| Cartesian product of inputs | Cannot finish; boundaries per field are used instead |
| Live OpenCTI, MISP, Neo4j, firewall devices | No instance in the qa stack |
| Load and denial of service | Out of the authorised scope |
| Assistant answers and prompt injection against a model | No model server in the qa stack; off-state and access checks only |
| Active Directory | The directory of the harness is OpenLDAP; nested groups and AD attributes are not exercised against a real AD |
