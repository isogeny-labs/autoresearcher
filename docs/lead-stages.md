# Lead priority and promotion, version 1

This is the intake and routing contract for research leads. A lead is a proposed
question or mechanism, not a scientific result. Stage describes how far its
evidence has been checked. Priority describes which eligible lead receives the
next unit of attention. Neither changes the claim grade of a result.

The same stage meanings apply in Otto. The workspace trunk holds curated lead
cards in its distillery, and crypto-autoresearcher holds the vaulted ECDLP lead
atlas. This generic Autoresearcher repository provides process audit tooling
and does not own either lead store. Otto owns evidence and decisions for checks
registered there; the vaulted harness owns its native research records. An OpenResearch import
or an adherence report cannot promote a lead. A Coordinator makes the promotion
request, which a separate reviewer checks against the cited records. A retrospective
Stage 1 review may be recorded from a frozen legacy card when its framed question,
related work, next check and falsifier can be checked directly. Stage 2 and 3
require registration and outcome records for that particular check.

## Lead record and history

Use one stable `lead_id` from intake onward. Each change is a new event that
references the preceding event. Never rewrite a decision, evidence reference,
score or rejection. A future implementation can store these as JSONL. Until
then, keep the event fields in the lead's review record and link its immutable
source. This design does not change an existing ledger schema.

| Field | Meaning |
|---|---|
| `lead_id`, `parent_lead_id` | Stable identity and an optional split or revision link |
| `question`, `mechanism`, `scope` | Testable statement, proposed route and claimed setting |
| `owner`, `created_at`, `updated_at` | Accountability and age of the current evidence |
| `prior_art`, `duplicate_of` | Sources checked and any earlier equivalent lead |
| `maturity_stage`, `status` | Evidence Stage 0–3 and `active`, `blocked`, `rejected` or `superseded` |
| `goal_fit`, `decision_value`, `test_readiness`, `cost` | Frozen integer priority inputs for this review |
| `priority_score`, `priority_version` | Derived score and `lead-priority/v1` |
| `evidence_refs` | Repo, commit, path, digest and record ID where available |
| `gate_checks`, `reviewer`, `reason` | Pass or fail for each promotion condition and explanation |
| `previous_event` | Digest of the preceding event for this lead |

Every evidence reference must resolve to an exact version. Missing evidence is
recorded as missing. A newer test creates a new event, preserving the earlier
ranking and stage decision. Split leads get new IDs and retain a parent link.
The workspace lead card's existing `stage` field names a research component.
Its existing score is a legacy assessment. Neither is an evidence-maturity
stage or a reviewed `lead-priority/v1` score. The workspace lead-testing
protocol's phases 1–3 are also separate.
For legacy cards, the workspace trunk assigns the Coordinator role as queue
owner and the Otto validator role for independent promotion review, then
reviews the 17 in-flight curated cards at `maturity_stage: 1` using their
framed questions, evidence, bounded checks and falsifiers. The four closed cards
remain at Stage 0. The vaulted atlas independently reviews 14 open rows at
Stage 1; two open rows with only a broad revisit condition and the conditional
pursuit cohort remain at Stage 0. Record
`priority_status: unreviewed` until a reviewer can check the ranking inputs
against pinned sources. Keep closed cards in the history. The trunk's
retrospective inventory records the current gaps for all curated cards.
An actual validator author must be distinct from the author of the decisive
evidence. Assigning the role alone does not complete a review.

## Priority

Rank Stage 1 and Stage 2 leads that have a named next check and no unresolved
blocking gate. Priority input review is a queue publication gate, independent
of maturity. Triage Stage 0 in arrival order. Stage 3 returns to the queue
only through a new child lead.
Record the four inputs as integers and the short reason for each. The
Coordinator proposes values. A reviewer confirms them from the lead card and
the current goal before the queue is published.

| Input | Range | Question |
|---|---:|---|
| Goal fit | 0–3 | How directly would an answer advance the pinned research goal? |
| Decision value | 0–3 | How much would the next check change a concrete decision, including a useful rejection? |
| Test readiness | 0–3 | How close is a bounded, discriminating check with accessible inputs? |
| Cost | 1–3 | How much time or compute would the next check consume? |

`priority_score = 4 × goal_fit + 3 × decision_value + 2 × test_readiness − cost`.
Sort by descending score, then lower cost, then older `created_at`, then
lexical `lead_id`. Recompute only after a goal, evidence, dependency or cost
change, and record the new inputs. Do not raise a score because a claimed
result sounds surprising. Stage does not add points. A blocked lead stays
visible with its blocker and is excluded from the runnable queue.

Resource allocation uses the next check, not the projected full program. The
Coordinator may choose a lower ranked lead for a documented dependency,
coverage or deadline reason. Record that override as an event so the queue
remains explainable. Apply a fixed budget to the next check before work starts.

## Stages and gates

| Stage | Required evidence | Permitted next work |
|---|---|---|
| 0, captured | Source, question, mechanism or explicit unknown, scope and owner | Triage and duplicate search |
| 1, framed | Stage 0 plus relevant cited work and known dead ends, a bounded falsifiable next check, scope or regime, and rough cost. Record duplicate uncertainty and any claim limits | Bounded pilot or formal specification |
| 2, registered | Stage 1 plus a preregistered Otto hypothesis or objective, or a native Autoresearcher registration for the same next check, pinned code or verifier, baseline and negative control where a measurement is proposed, numeric prediction and kill line, budget, confounders and claim ceiling | Execute the frozen check and collect its complete outcome |
| 3, adjudicated | Stage 2 plus a settled decision or verdict in the registering harness, completed audit or applicable independent replay, independent review of interpretation, and explicit treatment of null, failed and inconclusive outcomes | Distill a scoped fact, write up, or register a follow-up lead |

Stage 2 is registration, not success. Stage 3 means the proposed test has been
adjudicated, not that the lead was supported. Record the outcome separately as
`supported`, `refuted`, `inconclusive`, `instrument_failure`, `degenerate`,
`accept`, `reject`, `unavailable` or `invalid_spec`, as applicable. A Stage 3
negative result remains searchable. An infrastructure stop keeps the lead at
Stage 2 with `blocked` status until a new valid check is registered or the
instrument is repaired under the existing frozen contract.

Promote one stage at a time. Each promotion event names the exact gate version,
checks every required item, cites its evidence and names a reviewer who did
not author the decisive run or artifact. If a criterion fails, retain the
stage and record the missing item. New evidence cannot silently repair a
frozen registration. A materially changed claim, instrument, threshold or
scope becomes a child lead and, in Otto, a new hypothesis or objective.

## Harness handoff

1. The workspace trunk and the vaulted crypto-autoresearcher atlas hold the
   current lead records. Their Coordinators route Stage 0 and Stage 1 leads.
   This repository's adherence audit can check whether an agent followed the
   assigned procedure. That audit is process evidence only.
2. The Coordinator cites the Stage 1 lead ID in the Otto question when using
   Otto, or in the native Autoresearcher registration. Stage 2 cites that
   preregistered hypothesis or objective. Store the exact registration
   record ID in the lead's evidence references. Existing Otto `external_refs`
   can pin an external intake file on hypotheses and objectives.
3. Read the registering harness's decision, verdict, audit and review records for Stage 3.
   A reviewer compares the claim with its ceiling and checks whether replay
   independence and coverage apply. The lead event cites the registering
   harness's record IDs and ledger head digest.
4. Publish the updated queue from the latest valid event for each lead. Show
   stage, score, next check, blocker and last review date. Keep all older
   events and every negative result accessible.

Do not infer promotion from a filename, PR merge, prose claim, leaderboard
row or agent self-assessment. A later correction, retraction or audit failure
creates a new event with `blocked` or `superseded` status. The historical
Stage 3 event remains visible, while the current view reports the standing of
its evidence.
