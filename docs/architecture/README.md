# Platform architecture (proposal)

This is a proposal for turning the factory in this repository into a platform where many
organisations run software work through agents. It assumes that this is the goal; if it is not,
start by correcting section 1. Nothing here changes the hackathon submission.

Each section states a decision, the reason, what was rejected and when to look at it again. The
data boundaries are not only described: [`control.sql`](control.sql) and [`tenant.sql`](tenant.sql)
implement them, and [`test_boundaries.py`](test_boundaries.py) tries to break them on a real PostgreSQL.

| # | Question | Decision |
| --- | --- | --- |
| 1 | Who is the tenant? | The organisation that signs the contract |
| 2 | How are tenants related? | Not at all, except for a grant to one project that always expires |
| 3 | What separates their data? | A database, a login role, a bucket and an encryption key for each tenant |
| 4 | How do the parts talk? | One application, separate workers, state in PostgreSQL, no chat as a source of truth |
| 5 | Who trusts whom? | Agents are untrusted: a throwaway sandbox, no database access, one short-lived token |
| 6 | How does it scale? | Stateless API, more workers, limits and fair turns per tenant |
| 7 | Which technology? | Python and PostgreSQL first; anything more needs a requirement that asks for it |

## Where the factory stands today

What to keep, because it worked: separate roles, checks written from the specification before the
code is read, acceptance by someone other than the author, and evidence tied to an exact commit.

What a platform needs and the repository does not have yet:

- **An owner for the data.** The Exposure service keeps all teams in one memory and one file, with
  a filter in the code. That fits the contest, but one missed condition would show another team's data.
  All teams also share one day counter, so one team can block the writes of the others.
- **Process state outside the conversation.** The seats agree on state by messages. In stage 4, 26 of
  55 agent messages were about the slot for heavy checks, and the room stood still for 11 h 12 min,
  waiting for a usage limit to reset and then for a person to write "continue"
  ([FACTORY.md](../../FACTORY.md)).
- **A boundary around the agents.** Seats ran with `bypassPermissions` on the operator's computer.
  For one's own code that is a choice; for customers' code it is not acceptable.

## 1. Tenant

**Decision.** A tenant is an organisation: the party that signs the contract, pays and can demand that
its data be deleted. Everything else belongs to exactly one organisation.

```mermaid
flowchart TD
    O[Organisation = tenant] --> P[Project]
    O --> M[Membership]
    Person --> M
    P --> R[Repository]
    P --> S[Seat: role, model, mandate hash]
    P --> U[Run: specification hash, token budget]
    U --> T[Step]
    U --> C[Candidate: exact commit]
    C --> K[Check result]
    C --> D[Decision]
```

- A person is not a tenant and may belong to several organisations.
- A team is a role inside an organisation, not a tenant. The hackathon's teams would be projects or
  roles of one tenant.
- A seat is an identity inside a project. The agents of two organisations are never the same seat,
  even when they use the same model and mandate.

**Rejected.** *Person as tenant*: the work would leave with the employee. *Project as tenant*: billing,
members and keys would repeat for each project.

**Look again when** one contract covers several legally separate companies.

## 2. Relations between tenants

**Decision.** By default there are none. The single exception is `project_grant`: a host organisation
lets a guest organisation read or contribute to **one project**, until a date, and can revoke it at any
time. This covers a software house working for a client. There is no hierarchy of tenants.

Shared by everyone: public facts only (published vulnerabilities, package versions, the model price
list). They are read-only for tenants. Anything not on that list is private, and time belongs to
the tenant too: no organisation can move a clock that another one depends on.

**Rejected.** *Parent and child organisations*: every query would then have to answer "whose parent?".
*Copying a project to the guest*: two owners, and no way to take it back.

**Look again when** a customer needs a holding structure and is paying for it.

## 3. Data separation

**Decision.** Each tenant has its own database, login role, bucket and key. A small control
database holds accounts and the address of each tenant's database, and no customer content.

| Kind of data | Where it is | What separates tenants |
| --- | --- | --- |
| Accounts, members, grants, limits | Control database | Roles; workers cannot read people or grants |
| Projects, runs, steps, decisions, audit | Tenant database | The role of tenant A has no `CONNECT` right on the database of B |
| Specifications, prompts, results, evidence | Tenant bucket | Bucket and encryption key per tenant; the database keeps references only |
| Queue | Control database, identifiers only | Nothing to leak; the content stays with the tenant |
| Cache | In the process, for one request | No shared cache at the start |
| Logs and metrics | Shared system | Identifiers only, never content; a check in the gate scans for it |
| Backups | A dump per tenant database, encrypted with the tenant's key | One tenant can be restored or deleted alone |

There is a second boundary inside the tenant. Every row carries `project_id`, and row-level policies
show only the projects named for the current transaction. A member gets all projects, a guest gets the
granted ones, a worker gets the project of its run, and code that forgets to say gets **nothing**.
A guest with `read` gets a read-only transaction.

**What this does not separate.** Databases on one PostgreSQL server share its administrator, its disk
key, its write-ahead log and its processor. A customer who needs those separated gets their own server;
`placement` already allows it without a change to the code. The application itself can still reach every
tenant, because it must serve them all. That is why it loads the credential of one tenant per
request and checks `tenant_info` right after connecting.

**Rejected.** *One database with a `tenant_id` column*: cheaper and easier to migrate, but one mistake in
one query or policy opens everyone's code, and restoring one customer means picking rows by hand.
*A schema per tenant*: nearly the cost of separate databases with a weaker boundary.

**The price.** A schema change runs once per tenant, so changes must work with both the old and the new
code, and a tool must record which tenant is on which version. Connections need a pooler.

**Look again when** migrations or connections become the main operational work. Then split tenants
across servers; do not merge them.

## 4. Communication

**Decision.** One application with clear modules, plus worker processes. Not microservices: there is
one team, and each network boundary added now would need its own identity, versioning and failures.

```mermaid
flowchart LR
    U[Person or CI] -->|HTTPS| A[API application]
    A --> C[(Control database)]
    A --> T[(Tenant database)]
    W[Worker] -->|next step| C
    W -->|claim, finish| T
    W -->|starts and removes| S[Sandbox with one agent]
    S -->|run token| G[Gateway]
    G --> T
    G --> B[(Tenant bucket)]
    G --> L[Model provider]
    G --> H[Git host]
```

| From → to | How | Why |
| --- | --- | --- |
| Person → API | HTTPS, answers at once | Starting a run returns its id; the work continues without the connection |
| API → worker | A row in `dispatch`, identifiers only | A run takes minutes to hours and must survive a restart |
| Worker → tenant database | `claim_step`, `extend_step`, `finish_step`, `defer_step` | The only ways a step can change |
| Sandbox → everything else | The gateway, with the token of this run | The agent never holds a real credential |
| Module → module in the application | A function call | It can become a network call later, if a reason appears |

The tenant database is the source of truth and `dispatch` is a hint. A sweeper adds hints for ready
steps, so a lost one comes back, and a stale one ends at `claim_step`, which answers with nothing.

One step from start to finish:

```mermaid
sequenceDiagram
    participant W as Worker
    participant C as Control database
    participant T as Tenant database
    participant S as Sandbox
    W->>C: next_dispatch
    C-->>W: organisation, step
    W->>T: claim_step
    T-->>W: attempt 3
    W->>S: start with a token for attempt 3
    loop while the agent works
        W->>T: extend_step, attempt 3
        W->>C: extend_dispatch
    end
    S-->>W: result
    W->>T: finish_step, attempt 3
    W->>C: finish_dispatch
```

- **A worker dies.** Its lease ends and another worker gets attempt 4. If the first one wakes up, its
  attempt 3 is refused.
- **An answer is lost.** `finish_step` can be repeated: the result is stored once and tokens are counted once.
- **The provider's limit is reached.** `defer_step` puts the step back with a time to resume. No
  person has to write "continue".
- **Outside effects can happen twice**, because no database can undo a push. Each attempt therefore
  pushes to its own branch, and only the platform merges, after the decision.

The rules that the mandates ask for become rules of the database. The author cannot decide about
their own candidate, only a reviewer decides, and approval needs passed checks from someone else and no
failed one. The mandates still say *how* to work; they no longer guard *whether* the rule holds.

**Rejected.** *Chat as the coordinator*: see the 26 messages and the waiting above; keep messages for
content, not for state. *A workflow engine such as Temporal at the start*: a second system to run and to
separate per tenant, for four functions that PostgreSQL already does.

**Look again when** runs need long branching flows, waiting for people in many places, or versions of a
flow that run side by side.

## 5. Security

**Decision.** Everything inside a sandbox is untrusted: the agent, the customer's repository and its
dependencies. A repository can contain text that tells the agent to do something else, so no rule
may depend on the agent's obedience.

| Who | Identity | Reaches |
| --- | --- | --- |
| Person | OpenID Connect sign-in with a second factor | Organisations from `membership`, projects from grants |
| Application, worker | Its own workload identity | The secret store, for one tenant at a time |
| Seat in a sandbox | A signed token: organisation, project, run, step, attempt; ends with the lease | The gateway only |
| Operator | Named account, temporary access with a reason | Audited; no standing access to customer content |

- **The tenant comes from the verified token**, never from a header, path or body. A path that names
  another tenant is answered with 404.
- **Sandbox.** One per attempt, removed afterwards: its own kernel boundary, no administrator rights,
  fixed processor and memory, and no network except the gateway and an allowed list of package mirrors.
  Fixed resources also replace the "heavy slot": performance checks no longer disturb each other.
- **Secrets** live in a secret store. The database holds references. The gateway adds the model key
  and a Git token limited to one repository, so the agent sees neither.
- **Audit.** Every change to a run, step, candidate, check or decision records its actor in the same
  transaction. The application can add to this history only through a change, and cannot edit it.

What is lost when one thing leaks:

| What leaks | What the attacker gets | What limits it |
| --- | --- | --- |
| Run token | One project's run, until the lease ends | Short life, one attempt, token budget |
| Whole sandbox | The code of one repository, already in it | No other credentials and no open network |
| One tenant's database role | That tenant's records, without file content | No `CONNECT` right to others; replace one credential |
| Control database, read only | Names, members and addresses | No customer content and no secret values |
| Worker or application host | **Every tenant it can load credentials for** | The most valuable target: no customer code runs there, short-lived credentials, alerts on unusual reads of the secret store |

**Rejected.** *Containers alone as the sandbox*: the customer's code would share a kernel with other
customers. *Trusting the internal network*: one hole would open everything.

**Look again when** a customer requires their own sandbox hosts or their own model account.

## 6. Scaling

**Decision.** The API keeps no state, so more copies can run. Workers are added by the length of the
queue. `next_dispatch` gives the turn to the tenant with the fewest running steps and never exceeds
its limit. Three limits per tenant: steps at once, tokens per run, and money per month.

The first bottleneck will be the model quota, not the processor: all four seats shared one, and it stopped
the whole factory. The platform needs a budget per tenant, a queue that knows when the limit resets, and
the option of a customer's own provider account.

Cost follows context. Stage 4 was 42% cache reads and 32% cache writes, so each step should start with a
fresh context and references to files, not with the whole history of the run.

**Numbers to fill in before building.** The values below are placeholders for a first load test, not a
forecast:

| Number | Placeholder | Decides |
| --- | --- | --- |
| Tenants in a year | 50 | One PostgreSQL server or more |
| Steps running at once | 100 | Sandbox hosts and the size of the quota |
| Largest share of one tenant | 20 steps | `max_running_steps` |
| Longest step | 2 hours | Lease renewal, sandbox lifetime |
| Data that may be lost in a failure | 5 minutes | Backup method |
| Time to be back | 1 hour | Standby server or restore |

**Rejected.** *One process with state in memory*, as in the Exposure service: it cannot run in two copies.

**Look again when** the load test with your own numbers fails, or a tenant asks for another region:
then run a complete second copy of the platform there, and let `placement` say who lives where.

## 7. Technology

| Need, from the sections above | Choice | Rejected for now |
| --- | --- | --- |
| Separation, transactions, leases, fair turns | PostgreSQL 16 or later | A document database: the rules in section 4 need transactions and constraints |
| Application and workers | Python, which the repository already uses, with a typed web framework such as FastAPI | A second language: no requirement asks for it |
| Large content | S3-compatible storage with a key per tenant | Files in the database |
| Untrusted code | MicroVMs, or gVisor where they are not available | Plain containers |
| Sign-in | An existing OpenID Connect provider | Own passwords |
| Secrets | The cloud provider's secret store and key service, or Vault | Environment files |
| Seeing what happens | OpenTelemetry, with organisation, run and step ids | Reading room exports |

"Standard library only" was right for the contest. Here a maintained library for sign-in, HTTP
and database access is safer than own code: the request-body and access problems found in `stage-4` are
of the kind that such libraries and a threat model catch early.

## Order of work

1. **One page about the product**: who pays, for what, and what it will not do. Fill in the numbers in
   section 6 and correct sections 1 and 2.
2. **Two tenants, empty**: sign-in, control database, opening and deleting an account.
   *Done when* `test_boundaries.py` runs in the gate and the same attempts fail through the API.
3. **One thin run**: one project, one repository, builder and reviewer, one sandbox, from a
   specification to a decision. *Done when* killing any process at any moment still ends in one result.
4. **Hostile repository**: a repository that asks the agent to send out data.
   *Done when* nothing leaves the sandbox except through the gateway and the attempt is in the audit.
5. **All four seats and the limits.** *Done when* the load test passes with one tenant overloaded.
6. **Features.** From here the factory can build the platform itself, because the boundaries are tested.

## Running the boundary tests

```sh
cd docs/architecture
python3 -B -m unittest test_boundaries
```

They need the PostgreSQL programs, version 16 or later, on `PATH` or in the folder `PG_BIN` names, and
Linux, WSL2 or macOS (not as root). They start a temporary server without a network port and remove it
afterwards. `Tenant` in the test shows the steps for opening an account.

They cover the databases only. The API, gateway, sandbox, bucket, secret store and sweeper do not exist
yet, so sections 4 to 6 are design there, not something proven.
