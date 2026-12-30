# AIIR 3.1 | Deception and response lab

## Five-minute walkthrough
Use Python 3.10+ on an isolated disposable host, at the repository root. No packages, cloud credentials, DNS setup or production traffic required.

1. Run `python -m unittest discover`. Expect 15 passing tests. The HTTP test binds an ephemeral loopback port. The scale test generates 1,000 names in each scenario using a simulated clock. It does not measure throughput.
2. Run `python -m aiir demo > replay.jsonl`. The nine synthetic events use a fixed timeline and fresh pseudonyms. Inspect the protected_request sequence. The initial request returns 200. After two distinct services and a simulated SSO submission, the original peer receives 403. The second peer receives 200 despite reusing the link. At expiry the first receives 200.
3. Run `python -m aiir serve`. Open http://portal.localhost:8788/ in a local browser that resolves .localhost to loopback. Try /payments, /delivery or /cloud. Each JSON response gives the next host and path. Keep port 8788 and use the paths as issued. /login contains a single button with no credential fields. http://app.localhost:8788/ is the separate synthetic protected host. Invalid host references return 404. Never submit actual data.
4. In a second terminal in the same folder run `python -m aiir report` or `python -m aiir export > events.jsonl`. Exports are full snapshots. Deduplicate on audit. Stop with Ctrl+C.
5. Optional single-user drill only. Stop the service, run `python -m aiir reset`, then `python -m aiir serve --demo-deny`. Follow two successive service links from one workspace and click the login button within 300 seconds. The button itself returns 401. Check app.localhost for 403. Only loopback is eligible. All local clients share that address. To end early stop, reset, restart without the flag. Reset retains audit history.

## What the exercise measures
Payments follows settlement through reconciliation, risk, key aliases, treasury and statements. Delivery follows a repository through builds, images, signing, rollout and audit. Cloud follows roles through gateways, objects, snapshots, monitoring and regions. Each workflow cycles across six service types using new deterministic synthetic records. Links expire after 900 seconds and stop at 100,000 steps. They are bearer references limited to this lab. A spread across hosts does not imply separate machines.

A server-signed route binds a case, originating peer pseudonym, workflow, step, hostname, path and expiry. A cross_peer event means reuse by a different source, including benign forwarding. Two distinct services in one case plus a simulated sign-in by the same peer within a rolling five minutes meet the demo threshold. The sign-in is peer-correlated, not authenticated to that case. Repeated hits on one service do not qualify. No signal alone identifies ARTEX. Unknown and exempt peers remain review-only. Eligible demo decisions last 600 seconds without extension from requests to the protected app.

## SOC handoff
Use replay.jsonl as a fixture for Elastic or n8n. Map epoch as Unix seconds, peer to a pseudonymous keyword, case to a correlation keyword, event to event.action, status to http.response.status_code and audit to event.id. Keep decision, cross_peer, scene, expires and step under an aiir namespace. Example KQL after mapping:

    aiir.cross_peer:true or aiir.decision:("would_deny" or "deny_demo_app" or "review_shared_or_unknown")

Group by case, then peer and time. Protected requests carry peer rather than a case. Check approved QA, NAT, link preview and browser prefetch explanations. Compare against independent application logs before escalating. Example n8n flow: verified export → deduplicate by audit → group evidence → draft case → analyst review. No connector or real WAF action is installed. Pseudonyms are not actionable IP addresses. Avoid automatic blocks on IP, browser identity or a single token.

## Trust boundary
Loopback only. No production reverse proxy, port forwarding, external DNS, real tokens or customer traffic. The server ignores forwarded IP headers. It does not record submitted bodies, headers, query strings or raw links in the event database. Local browsers may retain URLs. State in .aiir contains the key, event history and decisions. Protect it and apply a retention limit. Use a separate empty --state directory per exercise. The HMAC chain detects edited records with an intact key. It cannot detect tail truncation without external checkpoints or defend against key theft. A bad chain stops startup and export. Preserve the directory for investigation. Never ship it with the kit.

This single-process lab uses local wall time, SQLite, unbounded history and a development HTTP server. Monitor disk space and stop after testing. No real attacker benchmark, distributed resilience, production throughput, or comparative superiority is established.
