# Community and earlier AI-agent security research

[English](../README.md) · [Dansk](../README.da.md)

The earlier project studied prompt injection and local policy enforcement for AI coding agents. Its MCP Gateway work addressed workspace reads and writes routed through supported tools. Clients could still use other routes. This research does not provide system-wide interception.

## What is in this repository?

The [Community Python source](../secureinjections/) and [rules](../secureinjections-rules/) include the Guard, Gateway, local proxy and inspection tools. The repository also contains [examples](../examples/) and [tests](../tests/). The [package metadata](../pyproject.toml) identifies the Community candidate as 0.6.0rc1.

- [Candidate status](../CANDIDATE.md) and [validation claims](release-claims-v0.6.0-rc1.md) distinguish historical tests from outstanding revalidation.
- [Local protection](local-protection.md), [supported integrations](supported-integrations.md) and [file ingestion](file-ingestion.md) describe the Community environment.
- [Threat model](threat-model.md), [network behavior](network-behavior.md), [Community privacy](privacy.md) and [false positives](false-positives.md) describe its boundaries.
- [Changelog](../CHANGELOG.md) and [third-party notices](third-party-notices.md) remain available.

## Earlier native beta

The separate macOS agent-security beta carried version 0.1.0. Its [historical setup, distribution notes and roadmap](https://github.com/JonaNorth/SecureInjections/blob/b1edb6dd9968eb73f4e9110b37325afaaafde4ce/README.md) apply only to that earlier track. See its [privacy baseline](../PRIVACY.md) and the [security policy](../SECURITY.md).

Neither private application is supplied here. The [Community license](../LICENSE) and [scope notice](../NOTICE) remain unchanged. No commercial product rights are granted by this documentation.
