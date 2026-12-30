![AIIR](docs/cover.svg)

# AIIR · External decoy and private dashboard

[Try the external edge](https://sercuz.github.io/AIIR/#edge) · [Explore the monitoring dashboard](https://sercuz.github.io/AIIR/#monitor)

The interactive demo runs locally in your browser with synthetic events. Choose **Run sample incident** to see a temporary denial and recovery.

Expose one synthetic portal on a dedicated HTTPS hostname. Keep the operations dashboard on loopback, accessible only through a private tunnel. The public portal has no dashboard route and never authenticates a real account.

[Deploy the edge and dashboard](sensor/README.md) · [Proxy configuration](sensor/nginx.conf.example) · [Security](SECURITY.md) · [Apache-2.0](LICENSE)

## AIIR Edge Suite

Run `python -m sensor.check > exercise.html` for a private dashboard preview with synthetic traffic. No installation or network access is required from a source checkout with Python 3.10+.

The single edge presents 16 linked API decoys across catalog, reports, archive, directory, identity, projects, builds, registry, releases, gateway, storage, backup, vault aliases, billing, audit and support. Select a case in the private panel to inspect activity and coverage.

## What operators see

| Signal | Meaning |
|---|---|
| Heartbeat and mode | Sensor reporting or stale, observe or enforce |
| Requests and distinct source IPs | Activity recorded in the retained window |
| Login views and sign-in attempts | Opening the page versus submitting the simulated form |
| Decoy links issued and used | A synthetic credential was generated versus successfully redeemed |
| Cross-IP uses | A different address followed the signed link |
| App denials | Protected requests denied by the optional proxy check |

The private timeline displays the latest 50 events with UTC timestamps, pseudonymous peers, case IDs and decisions. No passwords or raw access URLs appear in the dashboard. A hit alone cannot identify an AI agent.

## Start safely

Use a disposable staging host. Follow the [installation steps](sensor/README.md) to set the private journal path, start the edge on a Unix socket and launch the authenticated panel separately. Verify both boundaries before opening public traffic. The default mode is observation. HTTPS event delivery, TLS syslog and guarded temporary containment are optional.

Run the local checks from the source root with Python 3.10 or newer.

```sh
python -m unittest discover -v
```

[Contribute](CONTRIBUTING.md) · [Support](SUPPORT.md) · [Code of conduct](CODE_OF_CONDUCT.md)
