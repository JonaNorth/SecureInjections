# SecureInjections

**English** · [Dansk](README.da.md) — [Evidence](docs/evaluation.md) · [Collaboration](docs/research-and-collaboration.md)

## Review Danish documents before sharing them with AI

SecureInjections helps staff spot personal information they might otherwise send to an external AI service. Our private Mac prototype flags possible names in Danish PDFs, including scans. Staff can check the original page on their own device without uploading the file for analysis.

**In development · Synthetic documents only · No public download**

In a test of fictional PDFs, the exact name appeared in the primary findings on **161 of 179 target pages**. The other 18 show why staff still need to read the document. [See the results and limits](docs/evaluation.md).

This repository publishes product documentation and research results. The [public Community code](docs/community-security-research.md) covers earlier AI-agent security work. Cloning it does not install the document reviewer.

## What can slip through?

Imagine a municipal caseworker preparing a draft reply with AI. The case summary contains no names, but a scanned attachment still identifies a citizen. In a hospital letter, the same surname might belong to the patient or the clinician. Danish characters such as Æ, Ø and Å can be hard to read on a poor scan. The spelling, the person's role and where the name appears all matter.

Denmark's Data Protection Authority has [described incidents involving staff use of public AI services](https://www.datatilsynet.dk/presse-og-nyheder/nyhedsarkiv/2026/dec/skaerpet-fokus-paa-utilsigtet-brug-af-personoplysninger-i-ai) and [recommended workplace guidelines](https://www.datatilsynet.dk/regler-og-vejledning/behandlingssikkerhed/ugens-sikkerhedstip/2024/mar/forhold-dig-til-ai-vaerktoejer). These sources provide context only. No endorsement is implied.

## What the reviewer sees

```mermaid
flowchart TD
  subgraph Device["On the user's Mac"]
    A["Select PDFs"] --> B["See possible names and unread pages"]
    B --> C["Check each page against the original"]
  end
```

This conceptual diagram ends at human review. Staff decide separately whether to edit, withhold or share a document under their organization's rules. The prototype cannot redact files, send them or block uploads in other applications.

| Question | Current evidence |
| --- | --- |
| Which files can I review? | [PDFs with text, scans and mixed pages](docs/document-support.md). Coverage varies. |
| What about healthcare messages? | A separate [MedCom experiment](docs/evaluation.md) correctly attributed 60/60 eligible patient-name warnings but missed 15/24 damaged fields in attachments. |
| What stays on the device? | [Local analysis](docs/local-review.md) uses temporary storage. A later upload is a separate decision. |

## Work with us

We welcome public authorities, healthcare teams, researchers and businesses interested in evaluating Danish document workflows. [Propose a collaboration](docs/research-and-collaboration.md) using a general description only. **Never post personal or confidential data.**

[Development priorities](docs/roadmap.md) · [Community research and setup](docs/community-security-research.md) · [Report a vulnerability privately](SECURITY.md)

The document reviewer is proprietary. The existing Apache-2.0 grant covers the Community materials identified in [NOTICE](NOTICE) and [LICENSE](LICENSE). It does not cover the commercial product.
