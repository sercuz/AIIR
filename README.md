![AIIR • Deception and incident response](docs/cover.svg)

# AIIR

**Follow a decoy link across two clients. See which one gets denied, why, and when access returns.**

AIIR is a local lab for defenders studying automated and agent-driven intrusions. Run the built-in exercise without installing dependencies, opening a port or entering credentials. A decoy hit alone cannot identify an AI agent.

[Quick start](#quick-start) · [Field guide](docs/field-guide.md) · [Build a scenario](CONTRIBUTING.md) · [العربية](docs/ar.md) · [Security](SECURITY.md)

## Internet-facing decoys

Use [AIIR Edge](sensor/README.md) to expose synthetic HTTPS routes behind a reverse proxy. Collect JSON Lines, HTTPS or TLS syslog events. Optional temporary containment is disabled by default. The following quick start runs the isolated exercise.

## Quick start

From the repository root with Python 3.10 or newer, run

```sh
python -m aiir preview > review.html
```

Open **review.html** locally. The first client visits two synthetic services and submits an empty sign-in form. A second client uses a copied link. Look for these four requests in the nine-event timeline.

| Time since start | Client | Demo application | Reason |
|---|---|---|---|
| 0 s | A | 200 | Baseline |
| 6 s | A | 403 | Two services and sign-in in five minutes |
| 7 s | B | 200 | A copied link alone warrants review |
| 605 s | A | 200 | Ten-minute decision expired |

The replay simulates time and uses a temporary database. No waiting required.

## Choose an exercise

| Scenario | Starting route | Follow the evidence |
|---|---|---|
| Payments | /payments | Reconciliation through treasury and statements |
| Software delivery | /delivery | Source project through release and audit |
| Cloud | /cloud | Identity through storage and inventory |

Each scenario contains six synthetic service types. Signed references bind a case to a host and expire after 15 minutes. A new peer reusing a reference creates a review signal. No external services are contacted.

```sh
python -m aiir demo > replay.jsonl
python -m unittest discover -v
python -m aiir serve
```

Visit [the local portal](http://portal.localhost:8788/) with a browser that resolves .localhost to loopback. The optional server starts in observation mode. In another terminal run `python -m aiir dashboard > local.html` to review recorded activity. Use `python -m aiir export` for JSON Lines.

**Lab only.** Keep the server on loopback. Never expose it to the internet. The exercise affects only a synthetic application. See the [operating limits and reset procedure](docs/field-guide.md).

## Join the project

Start with a [two-service scenario](CONTRIBUTING.md), translate a walkthrough, or add a regression test for a benign crawler. Use the issue templates for reproducible bugs and proposals. Read [support](SUPPORT.md) before sharing any data.

[Release notes](CHANGELOG.md) · [Roadmap](docs/roadmap.md) · [Code of conduct](CODE_OF_CONDUCT.md) · [Apache-2.0](LICENSE)
