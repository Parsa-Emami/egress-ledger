# CLI contract

Run `python3 check.py <fixture.json>` from the repository or pass the absolute path to `check.py`. Inputs are UTF-8 JSON objects up to 2 MiB. The [passing fixture](../examples/pass.json) and [finding fixture](../examples/finding.json) define the current project inputs. This is a pre-1.0 interface.

| Exit | JSON status | Meaning |
| --- | --- | --- |
| 0 | ok | No findings |
| 1 | findings | One or more observations need review |
| 2 | invalid_input | Input could not be evaluated |

The output contains a `findings` array. The negative fixture demonstrates `egress_outside_allowlist`.

Both `approved` and `observed` must be arrays of flow objects. Use `[]` for an empty set. An empty string or object is invalid evidence. Matching includes the transport protocol and repeated observations are counted once.

Run `python3 scripts/benchmark.py` for 100 measured evaluator invocations against the checked-in negative fixture after one warm-up. Results are machine-specific. See R12 before comparing performance across systems.

## Offline Hubble subset

Run `python3 check.py examples/approved.json --hubble examples/hubble.jsonl`. Both files must be local UTF-8 text up to 2 MiB each. Use synthetic JSON lines with one flow wrapper per event, snake_case fields, upper-case protocol names, and explicit boolean is_reply. The [upstream schema](https://github.com/cilium/cilium/blob/a6620aa8fede33c2e245ab3d35f39b992047518a/api/v1/flow/flow.proto) defines the source fields. No client, discovery or policy update runs.

For this mode, specify only approved entries. Match both endpoints by exact namespace/kind/name plus destination port and protocol. Source and destination must each have exactly one workload. This subset accepts lower-case DNS labels for namespace and name, and alphanumeric workload kinds. Only non-reply, forwarded egress for TCP, UDP or SCTP enters the comparison. A drop, reply or ingress event counts as excluded. A forwarded observation does not establish an allowed policy decision.

Coverage counts include compared events before deduplication, unique transport tuples and exclusion reasons. Empty input, no comparable records or ambiguous identity, direction, transport, verdict or reply evidence produces incomplete_visibility (exit 1), even if all comparable entries match. Findings preserve comparable out-of-list tuples. Malformed JSON, repeated fields and invalid policies return exit 2. The report cannot establish completeness of a capture. Real cluster export validation is still open.
