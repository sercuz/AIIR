# AIIR Edge | Internet-facing decoys

Expose a dedicated HTTPS decoy hostname so visitors outside your network can reach it. Keep the application socket, evidence, credentials and control path private. This is a staging candidate. Validate in your environment before public use. The existing Python lab stays local.

## Deploy behind a reverse proxy

1. Use a separate disposable host or network segment. Deny access to production networks and cloud metadata. Allow outbound traffic only to approved collectors and essential infrastructure. Never share parent-domain cookies with real applications. Point one controlled DNS name at the proxy. Provision TLS and a rejecting default virtual host. For additional subdomains use separate instances and keys. Each instance holds independent state.
2. From the source repository root use a dedicated unprivileged account and a maintained Gunicorn installation in a virtual environment. Create /run/aiir with a private proxy group and no world access. Provision a persistent random key of at least 32 bytes in a private file. Keep state and credentials outside the checkout. Example for a new staging instance, replacing the reserved hostname and paths first.

```sh
export AIIR_HOST=portal.example.test
export AIIR_KEY_FILE=/etc/aiir/edge.key
export AIIR_MODE=observe
export AIIR_DB=/var/lib/aiir/activity.db
gunicorn --workers 1 --threads 4 --umask 007 --bind unix:/run/aiir/edge.sock 'sensor.edge:create()'
```

3. Adapt [the proxy example](nginx.conf.example). Keep the optional protected-location directives commented out. Test configuration with nginx -t. Confirm the proxy strips incoming headers and bodies and sets client IP from the actual connection. Behind another proxy configure authenticated trusted hops first. Never trust arbitrary forwarded IPs. Disable caching, URL tracing, body capture and logging of signed paths throughout the chain. Apply global request limits, connection limits and storage quotas too.
4. In staging, visit / and request /api/session. Follow access_url and then next. Submit the empty form at /login. Expect a 401 and a review event. A link reused from another IP triggers review_reuse. No password fields or real authentication. Distribute inert references only in authorized locations. A visitor must reach a lure for detection to work. The 24-step, 15-minute trails offer synthetic work without unbounded responses. Neither AI identity nor token cost is measured.

## Private operations dashboard

There is one public portal. GET /login displays a simulated SSO button. POST /signin always fails and never authenticates anyone. GET /api/session issues a signed synthetic access URL. Its first valid use counts as one redeemed case. Repeated requests in the same case do not increase that number. No actual credential is requested. Requests for /admin or /dashboard on the public side return 404.

Set AIIR_DB in the sensor service as shown above to enable local journaling. Pre-create the database directory on local disk, writable only by the sensor account. Without AIIR_DB the edge continues forwarding events without a dashboard. Run the following **separate process** from the repository root under an isolated account with read access to the journal and SQLite WAL sidecars. Provision an independent random ASCII password of at least 32 characters in a private file readable only by the dashboard account. Do not pass that file or password to the edge.

```sh
export AIIR_DB=/var/lib/aiir/activity.db
export AIIR_PANEL_FILE=/etc/aiir/panel-password
gunicorn --workers 1 --bind 127.0.0.1:9081 'sensor.monitor:panel()'
```

Use a private SSH tunnel to forward local port 9081 to 127.0.0.1:9081 on the server. Open http://127.0.0.1:9081 through that tunnel as analyst. Never publish the port or route the public proxy to the panel. Keep the panel behind administrator access controls. Basic authentication requires an encrypted tunnel. The dashboard is read-only.

The dashboard refreshes every 15 seconds. A heartbeat older than 45 seconds is stale. This tracks the sensor process only. Verify external reachability and downstream delivery separately. The last 24 hours are capped at approximately 100,000 events by periodic cleanup. Counts reflect retained events, including misses and protected-site denies. Distinct peers use keyed IP pseudonyms. Shared addresses can undercount, rotating IPs can overcount. A link issued is not proof of receipt. A valid use proves possession, not identity or AI involvement. The journal is operational telemetry, not an immutable audit log.

## Live event delivery

Collect stdout JSON Lines with a durable local log shipper. Restrict access and define retention because source_ip is the actual client address. The sensor omits bodies, user agents, query strings, raw links and cookies. Optional outputs work independently and simultaneously. Set these before starting the worker.

| Variable | Meaning |
|---|---|
| AIIR_API | Fixed HTTPS POST URL without credentials or query string |
| AIIR_TOKEN_FILE | Secret file for the collector bearer token |
| AIIR_SYSLOG | TLS syslog collector DNS name |
| AIIR_PORT | TLS port, default 6514 |

API receivers should accept one JSON object per request and return 2xx. Deduplicate by id or Idempotency-Key. Syslog uses RFC 5424 messages with octet-counted TLS framing, local0.info. Install the collector CA in the operating system trust store. Both adapters verify server certificates. Each has a 1024-event memory queue and a single sender. Failures and overflow go to stderr. No retries or persistence in the optional adapters. Alert on these errors and retain stdout for replay. Never point the webhook directly at an unrestricted firewall API.

Map epoch to UTC seconds, source_ip to source.ip, event to event.action, id to event.id and status to http.response.status_code. Keep schema, sensor, mode, case, scene, decision, cross_peer and expires under aiir. Group by sensor, case and peer. Flag review_reuse, review, would_deny and start_deny. Inspect protected application activity separately. Status is the sensor response. Expires is Unix seconds or zero. An unknown route records miss. Two valid distinct services in the same latest case from its originating IP followed by POST /signin inside a fixed 300-second window qualify. A sign-in is linked by address only. QA crawlers, scanners and shared exits can produce misleading sequences.

## Temporary deny and rollback

The optional NGINX authorization check returns 403 for a matching active decision and 204 otherwise. It needs the auth_request module. It can cause 5xx during outages even in observe mode. Test on a disposable protected vhost first. Do not replace or weaken existing authentication. Set AIIR_DEDICATED to space-separated explicitly approved, non-shared public client IPs and AIIR_EXEMPT to space-separated excluded CIDRs. Exemptions win. Start in observe, verify would_deny, then separately approve AIIR_MODE=enforce. Unknown sources stay review-only. Shared NAT, CDN nodes, partner ranges and corporate proxies must never be eligible. The sensor continues serving lures during the 600-second protected-site deny.

Use one worker. Restart or reload loses all decisions. State is capped at 10,000 tracked peers and 10,000 denies. To roll back remove the optional auth check, validate and reload the proxy, then restart the sensor in observe mode. Verify the protected endpoint with a second client and after expiry.

For a vendor WAF or firewall, use a private policy broker. Authenticate events, independently validate the peer, exclude shared addresses, require corroborating application telemetry and enforce scope, idempotency, a hard expiry, removal verification and an emergency disable switch. This release provides the event contract and proxy adapter only. No native vendor API writes.

## Acceptance checklist

Validate TLS, header spoof resistance, denied direct socket access, duplicate deliveries, sink outage, shared-IP exceptions, rollback, expiration and a healthy second client before enabling any enforcement. Test the actual reverse proxy and destination parsers. The automated suite exercises the application and transport fixtures, not your perimeter.

## Investigate a decoy interaction

Run `python -m sensor.check > exercise.html` from the repository root to generate an offline example using two documentation addresses. It uses temporary state, opens no ports and sends no events. Case filtering requires the running private panel.

One public hostname serves 16 synthetic resource types. Each valid response contains a stable workspace reference and a type-specific record. Follow next for the sequential path or related for a jump of four positions. Both paths expire with the original invitation and share a 24-position limit. No record connects to a real service. These are API representations, not independent protocol implementations.

On the private panel, select a case ID to see its most recent 50 events and the resource counts for that case in the retained window. Summary cards always remain global. A peer change can indicate forwarding or a shared crawler. Check independent evidence before taking action. Requests with no case ID cannot establish a link to the selected case.
