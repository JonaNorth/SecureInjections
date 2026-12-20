# What the tests show

[English](../README.md) · [Dansk](../README.da.md) · [Coverage and limitations](document-support.md)

All results below come from internal tests with fictional material on an Apple M1 Pro Mac. The PDF and message experiments used separate private prototypes. No customer deployment, external audit or independent human validation is represented.

## Danish PDF review · 19 December 2026

A development benchmark used two PDFs of 384 and 240 pages, plus a locked file that remained unread. The same 624 readable pages were processed twice, reversing file order. Both runs gave the following results.

| Question | Result per run |
| --- | --- |
| Did the primary person findings on the page include the exact expected name? | **161 of 179** target pages. On **18** pages the expected name was absent from those findings. |
| Did a page without a target produce a primary person finding? | **0 of 445** comparison pages. Other review notices could still appear. |

This measures the presence of a specific name on a page. An exact match does not establish that every other name was found or that every finding was correct. The comparison pages are a fixed set. They cannot establish a false-positive rate for everyday documents.

### Processing time on the same set

These measurements come from an experimental offline run without the application window. Elapsed time starts at document selection and ends when processing finishes, excluding human review. Peak memory is the highest sampled combined physical footprint of the review processes.

| First readable file | Elapsed time | Peak memory |
| --- | ---: | ---: |
| 384 pages | 144.54 s | 507.00 MiB |
| 240 pages | 143.83 s | 491.13 MiB |

Each order ran once. Dividing 624 pages by each elapsed time gives approximately 4.3 pages per second in both runs. The 161 exact matches out of 179 target pages correspond to 89.9%. Repeating the pages does not enlarge the sample. The results describe a prepared test environment, without a guarantee about startup, other hardware, scan quality or interactive performance.

## MedCom CareCommunication · 13 December 2026

A separate experiment used a fresh synthetic acceptance set of **84 messages and 168 PDF attachments**. A separate AI agent in the same system prepared the cases without seeing the candidate or its results. This was an internal holdout at the time of the test.

- **60 of 60 eligible messages** produced a warning for the expected patient name with the correct role. The other 24 were controls and produced no such warning. A control could be rejected before review.
- In 55 of the 60 cases the name was already marked in the comparison version. None of the five remaining cases was a previously unflagged message.
- **9 of 24 damaged fields** in attachments received the expected damage-specific warning. **15 were missed** by that measure. A correct message warning earned no credit for the attachment.

These are separate questions. Even when the patient was identified correctly in the message, an attachment could still require attention without a specific warning. The test does not establish general FHIR compatibility or clinical suitability.

## What remains unknown

Performance on real municipal and clinical documents, other languages and unfamiliar layouts remains unmeasured here. A useful [independent evaluation](research-and-collaboration.md) would report missed information, unnecessary warnings and reviewer workload separately.

## Earlier identifier tests

Separate internal tests in December 2026 examined fictional contact information in structured records and text. The experimental version flagged examples of postal addresses, email addresses and telephone numbers associated with people. Other offline checks covered a synthetic CPR example, a test payment card and a synthetic Danish IBAN.

These were targeted development checks in earlier software. They establish that the specific examples were exercised, without measuring general detection rates, the accuracy of the current PDF reviewer or the ability to prevent uploads in other applications.
