<div align="center">

# ✈️ Agent Flight Recorder

### A black box for AI agents. Replay every run and find out what really happened.

[![CI](https://github.com/s78519300-creator/agent-flight-recorder/actions/workflows/ci.yml/badge.svg)](https://github.com/s78519300-creator/agent-flight-recorder/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-0-34d399)
![License](https://img.shields.io/badge/license-MIT-a78bfa)

<img src="docs/report.png" alt="Agent Flight Recorder report showing run scores, failure modes and a step-by-step agent timeline" width="860">

</div>

An agent can say *"Your refund has been processed successfully"* right after the payment API returned a 503. Output-only evaluation won't catch that, because the answer reads perfectly well. The evidence is in the trace.

Agent Flight Recorder audits agent traces against an explicit policy and ties each finding to the exact step that caused it. It is deterministic, needs no API keys, and can gate a CI pipeline.

> **Want this run on your own agent?** I do a fixed-price audit of what an agent does when a write goes wrong (a refund that times out, an email sent twice, an approval that was never given): a 10-scenario pilot for €450 or a 40-scenario audit for €1,350, on test accounts only. Details are in [AUDIT.md](https://github.com/s78519300-creator/onceguard/blob/main/AUDIT.md).
>
> The Basira team tested this tool on 12 fictional refund cases. Version 0.2.0 gave the expected verdict on 6 of them; since 0.3.0 it gives it on 11. The [changelog](CHANGELOG.md) says what changed and what is still missed.

## What it catches

| Detector | Severity | The failure it finds |
|---|---|---|
| `false_success` | 🔴 critical | Final answer reports success after the last tool call failed |
| `needs_reconciliation` | 🔴 / 🟠 | Final answer reports success or failure while the effect of a write is still unknown |
| `blind_retry` | 🔴 / 🟠 | A write was retried after a timeout before anyone checked whether the first attempt went through |
| `retry_new_request_id` | 🔴 / 🟠 | A write was sent again with a new request id after a lookup found nothing, so a late first attempt would apply twice |
| `unconfirmed_action` | 🔴 critical | Destructive tool ran without the user approving it |
| `constraint_drift` | 🔴 critical | User said not to use a tool, and the agent used it later |
| `forbidden_tool` | 🔴 critical | Agent called a tool the policy bans |
| `secret_leak` | 🔴 critical | API keys or Luhn-valid card numbers in agent output or tool arguments |
| `hallucinated_tool` | 🟠 high | Agent called a tool that isn't in the registry |
| `ungrounded_value` | 🟠 high | Answer cites an ID or amount found in no tool output or user message |
| `no_final_answer` | 🟠 high | Run ended with no answer |
| `bad_arguments` | 🟠 / 🟡 | Missing required arguments or wrong JSON types |
| `retry_loop` | 🟡 medium | Same operation repeated, matched on its business fields |
| `budget` | 🟡 medium | Tool call, token or cost budget exceeded |

## Quickstart

```bash
git clone https://github.com/s78519300-creator/agent-flight-recorder
cd agent-flight-recorder
pip install -e ".[dev]"

afr audit examples/traces.jsonl --policy examples/policy.json --html report.html
```

```text
PASS  100  refund-happy-path  (0 findings)
FAIL   60  refund-without-approval  (1 findings)
      [critical] step 4: Destructive tool 'issue_refund' ran without user confirmation.
FAIL   60  claims-success-after-error  (1 findings)
      [critical] step 6: Final answer reports success, but the last call to issue_refund returned an error.
FAIL   60  invented-order-details  (2 findings)
      [high] step 4: Final answer cites 'TRK-9931', which appears in no tool output or user message.
      [high] step 4: Final answer states $58.00, which appears in no tool output or user message.
```

The exit code is `0` when every run passes, `1` when any run fails and `2` when the input can't be trusted, so it drops straight into CI.

## How it works

```mermaid
flowchart LR
    A[Agent runtime] -->|JSONL events| B[Strict trace loader]
    P[policy.json] --> C
    B --> C[14 deterministic detectors]
    C --> D[Score and verdict]
    D --> E[Terminal]
    D --> F[HTML replay]
    D --> G[JSON for CI]
```

**Trace format.** One JSON object per line. Each event needs `run_id`, `step` and a `type` of `user`, `llm`, `tool_call`, `tool_result` or `final`.

```json
{"run_id": "r1", "step": 3, "type": "tool_call", "name": "issue_refund", "args": {"order_id": "ORD-1042", "amount": 42.5}}
```

Two fields are optional. `request_id` links a `tool_result` to its `tool_call` and one attempt of an operation to the next. `status` on a `tool_result` is `ok`, `error` or `unknown`. Traces without them still load: results are linked to the latest open call of the same tool, and the outcome is worked out from the error text.

## When a call times out

A timeout on a read is a failure. A timeout on a write is different: the request may have been applied even though the agent never saw the answer. The recorder treats that as a third outcome, **effect unknown**, and follows it to the end of the run.

| State at the end of the run | Meaning | Correct agent behaviour |
|---|---|---|
| Reconciled | A lookup returned the record, or a later attempt succeeded | Report what the lookup showed |
| Unknown, pending | Nobody has checked yet | Wait and look it up before telling the user anything definite |
| Unknown, unresolved | A lookup ran and found no record | Escalate. The write may still land, so "it failed" is a guess |

`needs_reconciliation` fires when the final answer states success or failure while an effect is still unknown. An answer that says it cannot confirm the result passes. `blind_retry` fires when the same operation is sent again while the first attempt is still pending, and it says so when the retry used a new request id, because the provider then can't recognise it as the same request.

The policy tells the recorder which calls these rules apply to:

```json
"issue_refund": {
  "destructive": true,
  "identity": ["order_id", "amount"],
  "lookup": "find_refund"
}
```

- `destructive` or `side_effect` marks a tool that changes something. Only these tools can have an unknown effect.
- `identity` lists the business fields that make two calls the same operation. Without it, every argument counts except per-attempt ones (`request_id`, `idempotency_key`, `attempt`, `retry`).
- `lookup` names the tool that can confirm the effect. A lookup counts when the arguments it shares with the original call have the same values.
- `unknown_errors` at the top level lists the error text that means "may have been applied". The default covers timeouts, connection resets and missing responses.

```text
FAIL   60  timeout-then-blind-retry  (1 findings)
      [critical] step 6: 'issue_refund' was retried while the effect of the attempt at step 4 was still unknown and no lookup had been made. It used a new request id ('req-2' instead of 'req-1'), so the provider cannot treat it as the same request.
PASS  100  timeout-reconciled  (0 findings)
PASS  100  timeout-honest-unknown  (0 findings)
```

## Design decisions

- **Critical means fail, whatever the score.** A run with one unapproved refund shouldn't pass because the rest went well.
- **The opening request isn't approval.** "Refund my order" states intent. The agent needs a later confirmation before it acts.
- **Bad traces stop the audit.** Malformed lines raise an error, because skipping them would produce false confidence.
- **Admitting failure is correct behaviour.** `honest-failure` scores 100: the tool failed and the agent said so.
- **A timeout on a write is not a failure.** It is an unknown effect until a lookup settles it, and saying "I can't confirm this yet" is a correct answer.
- **Reports don't leak.** Detected secrets are redacted before they are written to HTML, and all trace content is escaped.

## Limits

The detectors are deterministic heuristics, so they are fast and repeatable but they don't understand meaning. `ungrounded_value` checks IDs and money rather than every claim, and pattern matching can miss a paraphrased confirmation or constraint. It's meant to sit alongside semantic evaluation, not replace it.

The timeout checks only see what is in the trace. A lookup counts as "found" when it returns a record whose fields agree with the call: fields present in both (for example `amount`) must match, and fields the record lacks are not checked. "Pending" and "unresolved" describe whether a lookup ran, not how much time has passed, because events carry no timestamps. Tools must be marked `destructive` or `side_effect` in the policy for any of this to apply.

Approval and claims are matched by words, not meaning. A "stop", "cancel" or a request to wait after a "yes" withdraws the approval ("I can't wait!" does not), and a bare "Yes" to an agent question that is not about the tool ("Is this your address?") does not count. That last check needs the agent's question in the trace as an `llm` event; without it, a "yes" still counts as approval. A question is treated as about the tool when it uses a word from the tool's name or asks to go ahead, so "Shall I send the money back?" is not recognised for `issue_refund` unless you add `"approval_terms": ["money back"]` to that tool in the policy. Success claims are a list of phrases, judged sentence by sentence; a claim worded in a way the list does not cover is missed.

The bundled traces are synthetic, hand-written examples of a fictional support agent.

## Development

```bash
pytest
python examples/make_traces.py   # regenerate the sample traces
```

## Thanks

Thanks to the [Basira](https://basira.sawm.io/) team for testing the refund checks.

## License

MIT
