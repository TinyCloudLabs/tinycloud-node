# Restart checkpoint — TC-2917, 2026-11-13

All implementation committed on `skgbafa/tc-2917-part-lifecycle` at `00d516f8`.
Full DuckDB-enabled core suite: **1171 passed** (`/var/tmp/tc2917-lifecycle-full.log`).
Pending command chain, exec78860: core/test Clippy → server Clippy → node `chunked_` status tests. Logs `/var/tmp/tc2917-lifecycle-{full-clippy,full-server-clippy,http-codes}.log`. If interrupted at18:55Z, rerun unfinished checks after resume notice. No production actions.

Next: green checks → draft stacked on #591 → exact head to Bobbie/Naomi → DELETE target `/home/tinycloud/cargo-targets/tc-2917-chunks`, stop/remove owned PG `tc2917-chunks-pg`, tell Naomi slot2FREE. Then no Cargo until reassigned. Keep flagOFF; filesystem/disk, conversion and ceiling-load conditions remain.

Build: -j2, DEV/TEST debug0; private HOME `/var/tmp/tc2917-chunks-private`, TC_HOME its `tc/`; CARGO_HOME `/home/tinycloud/.cargo`, RUSTUP_HOME `/home/tinycloud/.rustup`; own test PG URL `postgresql://tinycloud@127.0.0.1:55529/tc2917`, TINYCLOUD_ALLOW_LOCAL_PG=1.

Held heads: #582 `9e5918c9` carryPASS/freshCI43477627045 pending, Amos merges on NaomiGO+green; #589 `1993c42a`; #591 `b793045b`, CI43470750760attempt2 after timeout (if repeat, only that step timeout may increase); independent TC-2990 #594 `441b13ba`, Bobbie review/CI pending.

Detailed state/rulings: `/var/tmp/tc2917-builder-current.md`, `/var/tmp/tc2917-f1-f2-rulings.txt`, `/var/tmp/tc2917-conversion-ruling.txt`. This note is local/untracked; keep it out of public PRs.

18:36Z update: all local checks GREEN: 1171 core tests; core/test and server Clippy; 2 node HTTP mapping tests. Enabling delta pushed as draft #597, head 00d516f89f8b5b1f489b9167afddad464826f69b, base #591. Own PG and cargo target cleanup started; verify completed. No more cargo until slot reassigned.
CI: #591 attempt2 and #582 fresh CI both failed in the same 15-minute DuckDB node-binaries step. Inspect /var/tmp/tc2917-591-ci-second-failure.log; Naomi already authorizes raising ONLY that step timeout on #591 if second timeout. This is next, with Bobbie carry for changed head; report #582 failure to Amos/Naomi (no merge green gate). No prod action.
