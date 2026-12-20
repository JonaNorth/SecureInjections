# Local document review

[English](../README.md) · [Dansk](../README.da.md) · [Document support](document-support.md)

## Where the document goes

The reviewer selects local PDFs and sees page previews, possible names and indications of incomplete coverage. A finding gives the reviewer somewhere to look. It does not establish a person's identity or authorize disclosure.

The tested Mac setup runs document analysis on the device. The PDF analysis process ran with network access denied. With the necessary software and resources already installed, the tests needed no external analysis API. This matters even if staff eventually decide against sharing a file.

| Stage | Privacy considerations |
| --- | --- |
| Preparation | The private prototype depends on locally prepared software and language resources. First-run downloads and installation in a managed environment have not been independently assessed. |
| Review | Temporary local copies can contain document content. Page images and extracted text are available during review. Treat the device and any diagnostic output as sensitive. |
| Stop or change selection | The prototype cancels the current review and discards its displayed results. Treat interrupted work as incomplete. This is no guarantee of secure deletion. |
| Subsequent sharing | Staff can bypass review. Other applications and external AI services have their own network, access and retention policies. |

The tests do not establish device-wide network silence, absence of telemetry, content-free logs or deletion of every copy of extracted text. No compliance determination or security certification follows from local processing. Use fictional material only.

## Why this matters in practice

An HR team might remove a name from a letter but overlook a contact list in a spreadsheet. A legal team might miss a name in a scanned exhibit. These fictional examples illustrate the need to check every attachment, including [unsupported formats](document-support.md).

The [NSW Reconstruction Authority](https://www.nsw.gov.au/departments-and-agencies/nsw-reconstruction-authority/northern-region/northern-rivers/resilient-homes-program-data-breach) reported an unauthorized upload of personal information to an AI tool. The [Victorian Information Commissioner](https://ovic.vic.gov.au/regulatory-action/investigation-into-the-use-of-chatgpt-by-a-child-protection-worker/) investigated the use of ChatGPT in drafting a child protection report. Neither case evaluates SecureInjections.
