# Home Connect adaptive polling (v2.8.1)

## Purpose

The plugin refreshes its FiestaBoard-facing data on the existing 300-second cadence, but it no longer requests every appliance endpoint on every refresh. Each appliance has an independent, persistent due time. This reduces API usage while keeping high-priority appliances fresher and retaining the last known readings between API calls.

## Appliance polling policy

All times below are minimum intervals between successful status reads. An appliance detected as active moves to the 300-second active interval.

| Priority | Appliance | Idle interval | Active interval |
|---:|---|---:|---:|
| 1 | Dishwasher | 15 minutes | 5 minutes |
| 2 | Washing machine, Monday–Friday | 30 minutes | 5 minutes |
| 2 | Washing machine, Saturday–Sunday | 15 minutes | 5 minutes |
| 3 | Microwave / oven combination | 10 minutes | 5 minutes |
| 4 | Main oven | 4 hours | 5 minutes |
| 5 | Induction hob, 16:00–19:59 Europe/London | 20 minutes | 5 minutes |
| 5 | Induction hob, other times | 60 minutes | 5 minutes |

The hob remains monitored throughout the configured monitoring window. Its 16:00–20:00 usage pattern is a weighting, not an exclusion rule. Short microwave sessions can still occur between polls and cannot be guaranteed to be captured.

## Related endpoints

- Appliance discovery remains cached for up to six hours.
- Cooktop settings are read separately: every 20 minutes during the hob's weighted peak and hourly outside it.
- Active-programme/options data is fetched only when the appliance is active and the cached programme/time data needs it; repeat reads are throttled to 15 minutes.
- A successful empty response advances that endpoint's due time but does not erase a previously useful non-empty snapshot. Failed requests do not advance the successful-poll timestamp.

## OAuth and request budget

A still-valid access token is reused until its expiry safety margin is reached. Refresh exchanges are serialized so concurrent plugin invocations cannot all refresh the same token. The returned expiry is stored as the actual expiry; the safety margin is applied once when deciding whether to refresh.

The plugin retains its conservative 925-request daily internal ceiling. Successful token endpoint exchanges and successful Home Connect API GETs both consume this internal budget. Appliance requests are considered in the user's priority order (dishwasher, washing machine, microwave, main oven, hob) when the budget is constrained. The external provider's rate-limit response remains authoritative.

## State and compatibility

Per-appliance status, settings and active-programme snapshots, active state, and successful-poll timestamps are persisted in the existing plugin state file. If an appliance is not due, the formatter uses its last known values rather than blanking its attributes. The established appliance rows, aliases, output attributes, and note formatting are retained.

The global monitoring window remains configurable and defaults to 07:30–23:45. The plugin's minimum refresh remains 300 seconds. Manual Refresh Now retains its existing force semantics (including bypassing the monitoring window) but cannot bypass the API budget or provider suspension.

## Rollback

The known-good v2.7.4 source is preserved on branch `rollback-v2.7.4-before-polling`, pointing to commit `5e28b2d1df13c30159e63edd477ce64d2bffae43`. The new source is committed directly to `main`; it is not deployed by this commit.
