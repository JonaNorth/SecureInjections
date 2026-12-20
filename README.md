![SecureInjections](docs/assets/secureinjections.png)

**English** · [Dansk](README.da.md) — [Results](#engineering-results) · [Privacy](#local-processing-and-privacy) · [Collaboration](#work-with-us)

# Protect personal information before sharing documents with AI

SecureInjections is a Danish privacy technology project developing software for organizations that handle confidential documents. Our goal is to help employees spot personal and sensitive information **on their own device**, before they decide what to share with an external AI service.

**Active development · Private Mac prototype · Synthetic evaluation**

## What we are building

A caseworker wants help drafting a reply. The case summary contains no names, but a scanned attachment identifies a relative. The challenge is to catch that detail while the document is still under the caseworker's control.

Today the prototype flags possible names in Danish PDFs, including scans, and brings the reviewer back to the original page. Our next goal is to help staff review more kinds of information on the computers they already use at work.

![A selected name in the Danish review window alongside the original meeting notes](docs/assets/context.png)

*The selected name belongs to the applicant's brother. The reviewer can check that relationship in the text. All three screenshots show a private development build with a fictional municipal case, separate from the benchmark below.*

<details>
<summary>See the start screen and the invitation on page one</summary>

![Local PDF selection before opening a file](docs/assets/start.png)

![A possible name selected beside a fictional invitation to a meeting](docs/assets/invitation.png)

</details>

## Engineering results

**624 readable pages in under 2½ minutes** in each of two offline runs on an Apple M1 Pro. We tested the same synthetic PDFs in both file orders, without the application window. Times exclude human review.

| PDF evaluation · 19 December 2026 | Result per run |
| --- | ---: |
| Readable pages | 624 |
| Target pages with the exact name among primary findings | **161/179 (89.9%)** |
| Comparison pages with a primary person finding | **0/445** |
| Processing time | 143.83–144.54 s |
| Average throughput | ≈ 4.3 pages/s |
| Peak combined physical memory, sampled | 491.13–507.00 MiB |

On **18 target pages** the primary findings lacked the exact expected name. The percentage measures that one task. It cannot tell us how much personal information the reviewer would find in general, or how often ordinary documents would trigger false alarms.

### Healthcare messages and their attachments

In a separate internal test of 84 fictional MedCom CareCommunication messages on 13 December 2026, **60/60 eligible messages** had the expected patient-name warning attributed to the correct role. In the attachments, **9/24 damaged fields** received the expected damage warning. **15/24 were missed** by that measure.

A correct message warning tells us little about the attached PDF. Neither experiment establishes production reliability. [Read the evaluation and its limits](docs/evaluation.md).

## Why check before sharing?

On [1 December 2026, Denmark's Data Protection Authority](https://www.datatilsynet.dk/presse-og-nyheder/nyhedsarkiv/2026/dec/skaerpet-fokus-paa-utilsigtet-brug-af-personoplysninger-i-ai) described reports of employees uploading documents or pasting personal information into public AI services against workplace rules. It highlighted the limits of guidance alone and the need for appropriate technical safeguards and checks on their effectiveness. [Workplace guidance](https://www.datatilsynet.dk/regler-og-vejledning/behandlingssikkerhed/ugens-sikkerhedstip/2024/mar/forhold-dig-til-ai-vaerktoejer)

In Australia, the [NSW Reconstruction Authority](https://www.nsw.gov.au/departments-and-agencies/nsw-reconstruction-authority/northern-region/northern-rivers/resilient-homes-program-data-breach) reported that information about **2,031 people** was uploaded to ChatGPT. These sources document the problem. Neither authority endorses SecureInjections.

## Designed around Danish documents

In a fictional discharge summary, a patient, a relative and a clinician share a surname. A heading or the placement of a signature can change how a reviewer interprets it. On a faded scan, even one character such as Æ, Ø or Å can change the spelling.

We study Danish healthcare terminology, structured MedCom messages and the letters, forms and scanned attachments used in public administration. Healthcare and municipal casework are particular research interests.

| Potential application | Documents a team might review |
| --- | --- |
| Healthcare | Referrals, patient letters and discharge summaries |
| Municipalities | Citizen correspondence and case files |
| Legal | Contracts and exhibits |
| Finance | Customer letters and financial statements |
| Human resources | Applications and employment agreements |
| Education | Student correspondence and support decisions |

These are examples for future evaluation. No sector deployment is claimed.

## Local processing and privacy

```mermaid
flowchart TD
  subgraph Local["On the employee’s device"]
    A["Select PDFs"] --> B["Review possible names and unread pages"]
    B --> C["Check the original page and surrounding text"]
  end
  C -.-> D["Employee decides what to withhold, change or share"]
```

The prototype ends at human review. The prepared Mac setup uses local CPU processing for text recognition and needs no external analysis API. Temporary local copies can contain document content. Stopping a review does not guarantee secure deletion.

**Review every page.** Poor scans, ambiguous names and unsupported content can lead to missed or incorrect findings. The prototype cannot anonymize files, send documents or block uploads elsewhere. Each organization remains responsible for its decisions and GDPR obligations.

[Data handling](docs/local-review.md) · [Document support and limitations](docs/document-support.md)

## Development priorities

- **Earlier experiments** tested synthetic CPR numbers, addresses, telephone numbers, email addresses, payment card and IBAN examples, including structured records. These [separate tests](docs/evaluation.md#earlier-identifier-tests) do not establish coverage in the PDF reviewer.
- **Under development** — Danish name recognition, page coverage, optical character recognition (OCR), healthcare document review and lower processing time and memory use.
- **Next evaluation priorities** — broader personal information coverage, realistic Danish administrative layouts, independent testing, more file types and a clearer review experience.
- **Under consideration** — Windows CPU support, assisted anonymization, organizational policies and controlled institutional pilots. [Roadmap](docs/roadmap.md)

## Work with us

We welcome Danish municipalities, regions, public authorities, universities, healthcare teams, data protection professionals, document management providers and organizations exploring responsible AI use.

[Start a public conversation in Danish or English](https://github.com/JonaNorth/SecureInjections/issues) with a general workflow description only. We would like to discuss blank templates, entirely fictional cases, public standards, layout specifications, terminology and independent evaluation. We must establish rights for commercial research and development before using any material.

**Never submit personal information, patient records, confidential documents or credentials.** [Collaboration guidance](docs/research-and-collaboration.md) · [Report a vulnerability privately](SECURITY.md)

## What is public?

The document reviewer is proprietary and unavailable for public download. This repository publishes documentation and results alongside [earlier Community research on AI-agent security](docs/community-security-research.md). Cloning it gives you the Community source only. The existing Apache-2.0 grant for [Community materials](NOTICE) does not cover the commercial product. [License](LICENSE)
