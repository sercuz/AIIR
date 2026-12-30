# Contributing to AIIR

Fork the project and work on a focused branch. Python 3.10+ runs the source directly. Start with `python -m unittest discover -v`. Keep contributions under Apache-2.0 and submit only material you have permission to share.

## First contribution • a synthetic shop

Add a member to the top-level object in aiir/scenarios.json. This example uses two services.

```json
"shop": [
  ["orders", "v1/orders", "item"],
  ["returns", "returns", "ticket"]
]
```

Each triple defines a host prefix, route and generated field. Use lowercase letters for scenario names. Services need distinct names. Never use real hostnames, credentials or customer data. Restart the lab and open /shop. Follow the returned host and path using port 8788. Check that the second response contains a ticket. Include a benign repeat-visit test. The scale test should cover 1,000 hosts per scenario.

## Review checklist

- Add or update tests, including one false-positive case. Explain any changes to event fields.
- Run the tests and preview command from the README. Review staged files for secrets and state.
- Keep observation as the default. No internet listeners, real enforcement or external telemetry.
- Open a pull request describing the user problem, evidence and rollback. Maintainers review safety and backward compatibility before merging.
