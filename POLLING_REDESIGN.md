# Home Connect polling redesign (RC1)

## Goals and invariants

- Keep the FiestaBoard plugin refresh at 300 seconds.
- Keep the configured monitoring window (default 07:30–23:45 Europe/London).
- Do not treat appliance usage patterns as hard operating windows.
- Retain last-known appliance data between individual API polls.
- Preserve all existing output attributes and the manual refresh behaviour.
- Enforce a conservative daily request budget and prioritise appliances in this order:
  1. Dishwasher
  2. Washing machine
  3. Microwave/oven
  4. Main oven
  5. Hob

## Initial adaptive schedule

The scheduler runs on every normal 300-second plugin refresh, but makes a request only when that appliance's own next-poll time is due.

| Appliance | Idle polling | Active polling | Rationale |
|---|---:|---:|---|
| Dishwasher | 15 minutes | 5 minutes | Frequent use and long programmes; capture progress and countdown |
| Washing machine, Mon–Fri | 30 minutes | 5 minutes | Usually 0–2 loads on weekdays |
| Washing machine, Sat–Sun | 15 minutes | 5 minutes | Higher weekend use |
| Microwave/oven | 10 minutes | 5 minutes | Short sessions; best-effort activity detection |
| Main oven | 4 hours | 5 minutes | Rare use, typically 1–2 times weekly |
| Hob, 16:00–20:00 | 20 minutes | 5 minutes | Likely peak period, not an exclusive window |
| Hob, other times | 60 minutes | 5 minutes | Retain occasional detection outside peak hours |

All active polling returns to the idle schedule after an inactive state is observed. Appliance-specific intervals are defaults and should be configurable after the first measured usage period.

## Request-budget controls

- Keep a hard ceiling below the provider's 1,000-call daily limit.
- Reserve a configurable safety margin for token renewal, discovery, and conditional programme/settings endpoints.
- Schedule due appliances in the priority order above when budget is constrained.
- Do not spend the remaining budget on low-priority appliances while a higher-priority poll is due.
- Record calls by endpoint and appliance, plus skipped/deferred polls and reason.
- Count OAuth token requests separately from appliance API GETs in diagnostics, while accounting for both conservatively in the total request ceiling until provider accounting is verified.
- Avoid unnecessary active-programme and cooktop-settings reads with independent TTLs.

## Token handling

- Reuse a still-valid access token.
- Refresh only when expiry is within the configured safety margin.
- Use a process-wide single-flight lock and re-check token expiry after acquiring it to prevent overlapping refresh exchanges.
- Persist the access-token expiry and encrypted token cache.
- Never log token values or ask the user to disclose credentials.

## Persistent per-appliance cache

Persist per appliance:
- latest status items and timestamp;
- latest settings items and timestamp (cooktop);
- latest active-programme options and timestamp;
- last known active/inactive state;
- next due time / last poll time.

On each 300-second refresh, combine newly fetched data with each appliance's last-known values and run the existing output/attribute formatter against that merged snapshot. A skipped poll must not blank an appliance's values.

## Validation before deployment

- Unit-test schedule classification, weekday/weekend behaviour, hob peak weighting, active-to-idle transitions, due ordering, budget deferral, and cache retention.
- Test token reuse and concurrent refresh single-flight.
- Test that monitoring-window boundaries and manual refresh remain unchanged.
- Verify all current output keys and appliance aliases remain present.
- Do not deploy until tests pass; retain the current main branch as rollback.
