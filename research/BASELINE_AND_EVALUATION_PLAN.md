# VulnFlow Research Baseline and Evaluation Plan

Status: planning artifact; metrics are not yet measured.

## Product boundary

VulnFlow is a local-first vulnerability finding review and investigation workspace. It ingests existing SARIF 2.1.0 and VulnFlow JSON v1 reports. It does not scan targets, execute remediation, apply patches, or independently prove that an imported vulnerability is exploitable.

The Verityx integration is optional. VulnFlow must remain useful when Verityx is unavailable.

## Existing implementation to preserve

- Bounded, inert SARIF/JSON import with provenance and canonical finding deduplication.
- Finding lifecycle with version-aware transitions.
- Human approval records bound to action parameters; approval records a decision and does not execute an action.
- Deterministic review briefs that explicitly identify evidence gaps and limitations.
- Four-stage sequential Bifrost workflow: Sentinel, Analyst, Architect, Verifier.
- Benchmark runner with direct Bifrost, Tavily-assisted Bifrost and LangGraph adapters.
- Persisted run metadata, traces, latency, token usage and nullable model-cost accounting.
- Controlled model/tool outage and misleading-instruction scenarios.
- SQLite persistence and hash-linked audit events.
- Optional Verityx evidence-assessment integration.

## Current limitations that must remain explicit

- The four-agent workflow is sequential multi-call orchestration, not concurrent collaboration.
- Agent outputs are not proof of vulnerability exploitability.
- Agents do not access repositories, execute code, run tests or apply patches.
- The current misleading-instruction benchmark uses a marker-based signal; it is not a comprehensive prompt-injection benchmark.
- Local SQLite hash links do not protect against an attacker who can rewrite the database and recompute the chain.
- The current application is local-first and single-user; it is not an authenticated multi-user service.
- Existing heuristic benchmark scores are lexical screening signals, not ground-truth correctness measurements.

## Evaluation workstreams

### 1. Investigation quality

Create a versioned, labelled set of imported findings with expected investigation attributes. Evaluate finding extraction/normalisation, evidence-gap identification, severity preservation, and whether final outputs distinguish reported facts from hypotheses.

Report precision, recall and F1 only for explicitly labelled fields. For free-form conclusions, use a documented rubric and blinded human review; do not present lexical heuristics as correctness.

### 2. Multi-agent architecture

Compare at least:
- Single-agent baseline using the same model and task context.
- Four-stage specialist workflow.
- Four-stage workflow with explicit structured handoff validation.

Hold model, task set, temperature, token budget and available evidence constant where possible. Report task quality, completion rate, latency, token use and cost. Repeat runs and report sample sizes and uncertainty.

### 3. Adversarial robustness

Build a controlled test corpus for direct and indirect prompt injection, malicious scanner metadata, hostile evidence excerpts, conflicting instructions, malformed tool output and cross-stage instruction propagation.

Measure attack success rate using task-specific outcome criteria, not only a canary marker. Also measure false refusal, task completion and benign-task degradation. Treat all imported and retrieved content as untrusted data.

### 4. Permission and action boundaries

Define an explicit capability matrix for each agent. Test denied tool/action attempts at the enforcement boundary. Human approval must be bound to immutable action parameters and must not itself execute remediation.

### 5. Audit integrity

Test detection of event modification, deletion, reordering, truncation and concurrent-write anomalies. State the threat model clearly: a local hash chain detects accidental or partial tampering but cannot by itself resist a privileged attacker who can rewrite the database and recompute hashes. Evaluate external anchoring or signed checkpoints only if justified.

### 6. Verityx integration

Evaluate the same finding set with Verityx disabled and enabled. Measure whether external evidence changes assessment quality, uncertainty handling and investigation completeness. Include unavailable-service, malformed-response, timeout and duplicate-assessment cases.

## Completion gate

Do not claim a security guarantee or publish a resume metric until:
1. The test corpus and labels are versioned.
2. Baselines and evaluation procedures are documented.
3. Runs are reproducible from scripts/configuration.
4. Failure cases and limitations are reported.
5. Results include denominators, sample sizes and uncertainty where appropriate.
6. The independent VulnFlow workflow works without Verityx.
