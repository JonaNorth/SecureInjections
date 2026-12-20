# Document support and limitations

[English](../README.md) · [Dansk](../README.da.md) · [Test results](evaluation.md)

The private PDF reviewer has been exercised on an Apple silicon Mac with synthetic files. There is no public installer or verified Windows release. “Integrated” means present in the private review prototype. It says nothing about completeness.

| Input | Status | What a reviewer can rely on |
| --- | --- | --- |
| PDF with selectable text | Integrated | Review possible names in page context. Text extraction can be incomplete. |
| Scanned PDF | Integrated, partial | Optical character recognition (OCR) can read visible text. Check spellings against the scan. |
| PDF with text and images | Integrated, partial | Both can yield findings. A readable text layer does not establish coverage of every image. |
| Multiple PDFs and multi-page files | Integrated | Review by file and page. Large files can take time. A locked file may remain unread alongside readable files. |
| Rotated, faint or damaged pages | Limited evidence | Check the original orientation and legibility manually. |
| PDF forms, comments and stored values | Experimental | Some additional PDF content has been studied. Visible pages may omit stored information. |
| Dynamic forms, embedded files and hidden content | Outside verified coverage | Do not assume these were inspected. |
| Standalone images | Outside the PDF picker | Scans inside PDFs are a separate case. |
| TXT, CSV, TSV, JSON, Markdown, DOCX and spreadsheets | Outside the PDF picker | No direct review claim for these files. |
| MedCom CareCommunication (FHIR) | Separate experiment | Patient-name attribution in fictional messages. Other structured healthcare messages and general FHIR support remain unverified. |

## How to interpret a finding

A reviewer can navigate to a page and, for some findings, a marked region. Precise location is not available for every result. An ambiguous word can be mistaken for a name. A name can be missed or misspelled. Check patient and practitioner roles, administrative labels and column layout in the original.

The published evidence concerns names. It does not establish reliable coverage of CPR numbers, addresses, email addresses, phone numbers, financial identifiers, diagnoses or other sensitive information. Mixed Danish and English material requires separate evaluation.

**Read every page**, including pages without findings. Stop and investigate missing pages, incomplete reviews and uncertain readings. A blank results list gives no assurance that a file is safe to share.
