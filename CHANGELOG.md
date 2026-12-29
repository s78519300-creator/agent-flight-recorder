# Changelog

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
