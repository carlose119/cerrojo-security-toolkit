# Vulnerability alert hardening before publishing

Close the useful observations left by the native review of the daily vulnerability alerts, before the next release.

Risk: item 2 (security) and item 4 (concurrency) - alerts can be lost, repeated or re-enabled by a race.

## Specs

- S1 (verbatim, user): "antes", answering the parent's question: "¿hago las mejoras de las alertas antes de publicar, o las dejo para la versión siguiente? Recomiendo hacer antes las dos que te conté: mostrar los envíos fallidos y no perder cambios de configuración hechos durante un envío."
- S2 (settings are never overwritten by a delivery): after delivering, the policy re-reads the stored configuration and changes only its own bookkeeping (alerted set and growth counts). Alerts disabled, recipients changed or the global rollback run while a message is being sent stay as the administrator left them. If the alerts were disabled meanwhile, nothing re-enables them.
- S3 (one run at a time): lock acquisition is atomic across processes, stale takeover included: of several runs starting together exactly one gets the lock, and releasing never removes a lock taken by another run. It works in multisite and with a persistent object cache, and falls back to refusing to run, never to running unlocked.
- S4 (growth is reported where it happens): the count of unrecorded findings is kept per component. Growth in answered components is reported even while another component is `unverified`; a count that falls and later rises again is reported again; a component alternating between answered and unverified does not repeat its message. The stored count shown to the administrator is the current one.
- S5 (identity): source ids that appear later on an already alerted core finding are recorded with it, so the finding does not alert again when only the new id remains. A finding whose ids are all unusable gets a hashed fallback identity instead of being skipped.
- S6 (reuse): a current core answer whose entries have no source id is reused for 12 h like any other; only snapshots of earlier schemas are queried again.
- S7 (memory): invalid UTF-8 is repaired without building one array element per character; a 2 MiB answer with one invalid byte stays within a 128 MB memory limit.
- S8 (proof): tests cover the 250 and 1000 finding bounds (kept scores, omitted counts, read-back) and the post-record callback (runs under the lock, skipped when busy or not recorded, an exception keeps the run status and releases the lock).
- S9 (panel): when every enabled channel fails, the panel says when it happened and that it will be retried, until a delivery succeeds. When the daily check is enabled but not scheduled, or its last run is older than 36 hours, the panel says so with what to do, and saving never claims it was scheduled when it was not. Site Health is `recommended` when no component was answered.
- S10 (compatibility): options stored by 7c239dc, already in use on a real site, keep reading: no lost set, no repeated alert, no alert storm.
- S11 (repository): test-first; tests never reach the network; every string is translated; docs state every limit; option inventory and counts stay right; no version bump.
- S12 (corrections from verification on real MySQL, T1; wins over S2 to S10 where they differ):
  - The policy reads its option row from the database, not from the request or object cache, when an evaluation starts and before it stores anything. It stores with a conditional write (only if the row still holds the value just read) and otherwise re-reads, merges and retries a bounded number of times. Saving settings, disabling and the global rollback use the same write, so neither side erases the other. The option cache is cleared after every write.
  - If the bounded retries run out, the administrator's settings win, and the run reports that its bookkeeping was not stored.
  - A run that starts after another finished sees what that one recorded and does not repeat its message.
  - A legacy total of unrecorded findings is kept until every component that could own it has answered, so an unanswered component after the update never causes a repeated growth message.
  - Taking the lock retries a bounded number of times after a deadlock, and still never yields two winners. Without a usable database handle inside WordPress the run is refused; the non-atomic fallback is removed.
  - A growth message that failed to send is retried even when it failed together with a new finding.
  - The tests of the overall bound assert the literal 1000 and fail when the bound or the severity order changes; a test fails when the stale takeover condition is removed.
- S13 (corrections from the second verification, T1; wins over S12 where they differ):
  - A legacy total waits only for components that could still answer. A component the service does not track, or one without a version, is resolved, so growth is still reported after the update.
  - A failed read of the option row is a failure, never "no row": the save or the run reports that it was not stored.
  - Only deadlocks are retried. A lock wait timeout fails at once instead of multiplying the wait.
  - A test fails when the byte-exact comparison is replaced by a plain one.
- S14 (last correction, T1): a failed read of the option at the start of a run is recorded and reported as `write_failed`, never taken for disabled alerts. A row that is absent, or alerts that are off, still read as disabled.
- S15 (from the native review of T1, done with T2):
  - A failed delivery that carried growth restores the previous count only for the components that grew.
  - A lock dated further in the future than its stale period counts as stale, so a corrected clock never blocks the check for long.
  - An existing option row with an empty value is told apart from an absent one, and can be overwritten by a save.
- S16 (corrections from the verification and native review of T2; wins over S9 and S15 where they differ):
  - A failed delivery is shown while there is something left to send. It goes away when a delivery succeeds, when a completed evaluation ends with nothing pending, and when the alerts are turned off (from the panel or the global rollback). An evaluation that could not check the components with pending findings does not clear it.
  - The panel and the notices say that an alert was sent only when it was. A failed delivery and a failed save are kept apart: neither hides the other, and a successful save of the settings does not clear a failed delivery. Settings that could not be read at the start of a run have their own text.
  - A site is not warned about a late or missing check right after enabling: there is no such warning while the scheduled event is in the future, or less than one hour late, unless the last check is older than 36 hours and the alerts were already on through that time.
  - A check dated in the future beyond a small clock difference is not current, in the panel and in Site Health.
  - The advice for each state works: nothing suggests running an event that is not scheduled, or that disabling WP-Cron prevents scheduling.
  - An empty option row can be overwritten in real WordPress, where `get_var()` answers null for an empty string; the test database answers like WordPress.
- S17 (last corrections, T2; wins over S16 and L9 where they differ):
  - Late rule. With the alerts on: no event is "not scheduled". Otherwise the last expected start is the event's time when it is already due, or the event's time minus one day when it is in the future (WordPress schedules the next event before it runs the current one). The panel warns only when that expected start is more than one hour ago and there is no check, or the last check is older than both 36 hours and that expected start. An event still due says that the check did not start; an event in the future says that it started but did not finish, and what to do (time or memory limits, the PHP error log, a manual check).
  - A pending component that is no longer tracked or has no version counts as resolved for a failed delivery; one that could still answer does not. A later failure keeps the earlier pending components that were not checked in that run.
  - Whether an alert was sent comes from the evaluation itself. When the panel cannot know, it says so instead of claiming either.
  - A failed save stays shown until a save of the bookkeeping succeeds or the finding no longer applies.
- S18 (last corrections, T2; wins over S17 where they differ):
  - Just before an alert is sent, the run records that a send started and for which components. The mark is replaced by the real outcome, or removed, when the run ends normally. If the run dies there, the panel says that the check was interrupted while alerting, that whether the alert was sent is unknown, and that it may be repeated. If the mark cannot be stored, the alert is still sent.
  - While a check is running (its lock is live), the panel does not say that a run did not finish, nor show that mark.
  - A failed save remembers its components, and goes away when none of them has anything left to alert, even if other components do not answer.
  - For the late rule, a check dated beyond the accepted clock difference counts as no check.
  - Settings that could not be read mean that no alert was sent, also in the notice shown when recording that failure fails.
- S19 (small follow-ups, T2):
  - Saving the settings with the alerts on keeps the mark of an interrupted send; turning them off removes it. A failure recorded after a save that ran during the send is not lost.
  - The panel reads the mark again after it finds that no check is running, so a run that has just ended is never shown as interrupted.
  - The docs say when a failed save stops being shown exactly as the code does.
  - A test covers component A with an earlier failed save that does not answer while component B alerts, and while B's delivery fails.

## Tasks

- T1 - Policy, report and lock: S2-S8, S10-S14. No new strings, docs or catalogue changes. Route: gentle-ai-worker, then independent verification. Commit: d7397b0, 439c3af.
- T2 - Panel, Site Health, docs and catalogue: S9, S11, S15-S19. Route: gentle-ai-worker, after the exposed file check is integrated (shared files). Commit: f7c48a2 to 377ce37 (see L14, L16).

## Log

- L1 (user, verbatim): "antes"
- L2 (parent): source of the list is L13 of `odd/tasks/vulnerability-and-exposure-checks.md`. The same non-atomic lock pattern is used by the core verification and the exposed file check; adopting the new lock there is a later step of T2.
- L3 (T1 candidate b15a857): on a private MySQL 8.0.30 the lock never had two winners (thousands of rounds, 12 processes), and S4 to S7 pass. S2 failed: get_option answers from the request cache, so a change made in another process during a delivery was still overwritten in 5 of 6 scenarios. S10 failed in one case (repeated growth message after the update when a component times out) and S8 did not prove the 1000 bound. Corrected in S12. Downgrading to 7c239dc after the option is rewritten makes alerts appear disabled; accepted, it was never released.
- L4 (T1 candidate bf6181c): second verification on private MySQL 8.0.30, MariaDB and a full WordPress: no change lost, one email per run, never two lock winners. One regression: a single untracked plugin kept the legacy total forever and silenced growth messages. Corrected in S13 with three small items. Accepted: option hooks fire after the write, and `added_option` is not fired. Not verified: WP-CLI, a real persistent object cache.
- L5 (T1 candidate decb02a): short re-check on real MySQL: nothing blocking. S14 covers a failed read at the start of a run. Accepted: one possible repeated growth message if the owner of a legacy total becomes untracked and returns; a component that never answers keeps the legacy total.
- L6 (T1 native review): b7b4508 approved with six advisory findings. Three go to S15. R4-001 (a slug over 100 bytes disabling the alerts) is not reachable: the report bounds slugs to 100 bytes first. R3-004 asked for tests: they are in the next commit. R3-001 (a later identity counted as growth with 500 alerted entries) is accepted. T1 commits: 64c7b50, b7b4508, 1288318; `composer check` exit 0, 1091 tests.
- L7 (T2 evidence): S9, S11, S15 written test-first on the rebased tree; `composer check` exit 0, 1194 tests; syntax check on PHP 8.1.10. Decision: a snapshot older than 7 days is recommended, never critical or good, and says that it is not current.
- L8 (T2 candidate f7c48a2, bdc484a): native review approved with nine advisory findings; independent verification in WordPress 7.1.5 on private MySQL found three false or premature panel messages, no alert lost or repeated. Both go to S16. Accepted: a failed webhook with a working email is not mentioned; two servers whose clocks differ by more than about 10 minutes could run a check at the same time.
- L9 (T2, S16 evidence): written test-first with panel and Site Health sequences; `composer check` exit 0, 1211 tests; syntax check on PHP 8.1.10. Decision: the panel warns about the daily check only when its event is missing or more than one hour late; the age of the last check no longer warns there. The result option moves to schema 2 and still reads schema 1.
- L10 (T2 candidate c960029, 9677b1d): native review approved with seven advisory findings; re-check in WordPress: the three false messages are fixed, no alert repeated, no change lost. The decision in L9 to drop the age of the last check silenced a daily run that always dies halfway, because its next event is already in the future. Corrected in S17 with the other findings.
- L11 (T2, S17 evidence): the late rule is one pure function with a table test; `composer check` exit 0, 1219 tests; syntax check on PHP 8.1.10.
- L12 (T2 candidate f453b81, db052ce): native review approved with five advisory findings; re-check in WordPress with the real wp-cron.php: the late rule is right in 12 of 13 states. Left: a run in progress reads as unfinished, and a run killed around the send leaves no trace and can repeat its alert. Both, and the reviewers' findings, go to S18. Accepted: a manual check newer than 36 hours hides a dying daily run; Site Health does not report it before 7 days.
- L13 (T2, S18 evidence): sequences with a separate PHP process that dies before and after the send; `composer check` exit 0, 1230 tests; syntax check on PHP 8.1.10. The result option moves to schema 3 and still reads schemas 1 and 2.
- L14 (T2 candidate 407b6cf, c59a503): native review approved with seven advisory findings; focused re-check in WordPress: nothing blocking, ready to integrate. T2 commits: f7c48a2, bdc484a, c960029, 9677b1d, f453b81, db052ce, 407b6cf, c59a503. Small follow-ups in S19. Accepted: chains of several failures can lose an explanation in the panel, never the alert; a clock set back by days delays the late warning.
- L15 (T2, S19 evidence): RED then GREEN; `composer check` exit 0, 1234 tests; syntax check on PHP 8.1.10.
- L16 (T2, S19 candidate 377ce37): native review approved with two advisory findings; quick check in WordPress: nothing blocking. Accepted, all very rare: the panel's second read of the mark comes from the option cache, so a run that ends in those milliseconds shows a false warning until reload; an old failure can reappear until the next run after alerts are turned off during a failing send and on again. Not verified in any round: WP-CLI, a real persistent object cache.
