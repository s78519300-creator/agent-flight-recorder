# Changelog

## 0.4.0

- A "yes" that answers a different question no longer counts as approval. When the agent's question is in the trace (an `llm` event before the user's reply) and it is not about the destructive tool, a bare "Yes" is not approval, and `unconfirmed_action` says which question it answered. "Should I refund the $40?" then "Yes" still approves. A reply that gives the go-ahead in its own words ("Yes, go ahead", "Yes, refund it") counts whatever was asked.
- A question is "about the tool" when it uses a word from the tool's name (`issue_refund`: "refund") or asks to go ahead. Other wordings can be listed per tool in the policy as `approval_terms`.
- With no agent question in the trace, nothing changes: the "yes" counts as before.
- The two test traces (`yes-to-address-check`, `yes-to-refund-check`) were contributed by the Basira team.

- `examples/before_after/`: two small refund traces showing the withdrawn-approval change between 0.2.0 and 0.3.0, and the "yes to a different question" case that is still missed. Requested by the Basira team.

## 0.3.1

- "Great, I can't wait!" after a "yes" was read as a withdrawal. "wait" now counts only as a request to wait ("Wait, stop", "Please wait"), and negated words ("can't stop", "don't cancel") no longer withdraw. Found by the Basira team.

## 0.3.0

Fixes for five of the six misses found by the Basira team's test of 0.2.0 on twelve fictional refunds.

- Approval withdrawn: a "stop", "cancel" or "wait" after a "yes" now cancels the approval, and `unconfirmed_action` names the step.
- `retry_new_request_id`: a write sent again with a new request id after a lookup found nothing.
- A lookup that returns a record for something else (for example another amount) no longer reconciles the call.
- Claims are judged sentence by sentence, so doubt about another matter no longer hides a success claim.
- More success phrases are recognised ("on its way", "went through", "refunded", "credited").
- A lookup that itself fails is reported as "proves nothing" instead of "no lookup was recorded".

Still a limit: a "yes" that answers a different question counts as approval.

## 0.2.0

Added

- Third tool outcome, **effect unknown**, for a write whose result never came back (for example a timeout). Set it with `"status": "unknown"` on a `tool_result`, or let the recorder infer it from the error text for tools marked `destructive` or `side_effect`.
- `needs_reconciliation` detector: the final answer states success or failure while an effect is still unknown. The message says whether the effect is "unknown, pending" (no lookup yet) or "unknown, unresolved" (a lookup found no record).
- `blind_retry` detector: the same operation was sent again while the first attempt was still pending. It reports when the retry used a different request id.
- Optional `request_id` on events. It links a result to its call and one attempt to the next. Traces without it are linked by tool name, as before.
- Policy fields `identity`, `lookup`, `side_effect` per tool and `unknown_errors` at the top level.
- Five example runs that start from the same timed-out refund.

Changed

- `retry_loop` now matches calls on their business fields (`identity`, or every argument except per-attempt ones such as `request_id`), so a retry with a new request id is still counted as the same operation.
- `false_success` no longer fires for an unknown effect. `needs_reconciliation` covers that case.

## 0.1.0

- First release: 11 detectors, HTML and JSON reports, CI exit codes.
