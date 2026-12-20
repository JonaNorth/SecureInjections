# SecureInjections

[English](README.md) · **Dansk** — [Testresultater](docs/evaluation.md) · [Samarbejde](docs/research-and-collaboration.md)

## Gennemgå danske dokumenter, før du deler dem med en AI-tjeneste

SecureInjections hjælper medarbejdere med at opdage personoplysninger, som de ellers kunne komme til at dele med en ekstern AI-tjeneste. Vores prototype til Mac markerer mulige personnavne i danske PDF-filer, også i skannede dokumenter. Medarbejderen kan kontrollere den oprindelige side på sin egen computer uden at sende filen til en ekstern tjeneste til analyse.

**Under udvikling · Kun til fiktive dokumenter · Kan ikke hentes offentligt**

I en test med fiktive PDF-filer indgik det præcise navn blandt de primære fund på **161 af 179 sider med et forventet navn**. De øvrige 18 sider viser, hvorfor det stadig er nødvendigt at læse dokumentet. [Se resultater og begrænsninger](docs/evaluation.md).

Her offentliggør vi dokumentation og forskningsresultater. Den [offentlige Community-kode](docs/community-security-research.md) stammer fra vores tidligere arbejde med sikkerhed for AI-agenter. Prototypen til dokumentgennemgang følger ikke med.

## Hvad kan man overse?

Forestil dig en kommunal sagsbehandler, der bruger AI til at skrive et udkast til et svar. Sagsbeskrivelsen er fri for navne, men i et skannet bilag kan man stadig se, hvem borgeren er. I et hospitalsbrev kan samme efternavn tilhøre både patienten og behandleren. Æ, Ø og Å kan være svære at læse på en utydelig skanning. Både stavemåden, personens rolle og navnets placering har betydning.

Datatilsynet har [beskrevet brud på persondatasikkerheden ved brug af offentligt tilgængelige AI-tjenester](https://www.datatilsynet.dk/presse-og-nyheder/nyhedsarkiv/2026/dec/skaerpet-fokus-paa-utilsigtet-brug-af-personoplysninger-i-ai) og [anbefalet retningslinjer på arbejdspladsen](https://www.datatilsynet.dk/regler-og-vejledning/behandlingssikkerhed/ugens-sikkerhedstip/2024/mar/forhold-dig-til-ai-vaerktoejer). Henvisningerne er baggrundsinformation og indebærer ingen anbefaling af SecureInjections.

## Sådan foregår gennemgangen

```mermaid
flowchart TD
  subgraph Device["På medarbejderens Mac"]
    A["Vælg PDF-filer"] --> B["Se mulige navne og ulæste sider"]
    B --> C["Kontrollér hver side i originalen"]
  end
```

Figuren viser princippet i den lokale gennemgang. Medarbejderen tager derefter stilling til, om dokumentet skal ændres, tilbageholdes eller deles efter arbejdspladsens regler. Prototypen kan hverken anonymisere eller sende filer. Den kan heller ikke blokere uploads i andre programmer.

| Spørgsmål | Hvad ved vi i dag? |
| --- | --- |
| Hvilke filer kan jeg gennemgå? | [PDF-filer med tekst, skannede sider eller begge dele](docs/document-support.md). Ikke alt indhold kan læses. |
| Hvad med sundhedsfaglige meddelelser? | I et særskilt [MedCom-forsøg](docs/evaluation.md) blev navnet knyttet til den rette patient i alle 60 relevante tilfælde. I bilagene blev 15 af 24 beskadigede felter overset. |
| Hvor behandles oplysningerne? | [Den lokale analyse](docs/local-review.md) bruger midlertidig lagerplads. Eventuel deling sker særskilt. |

## Samarbejde

Vi vil gerne i dialog med myndigheder, sundhedsvæsenet, forskere og virksomheder om afprøvning af danske arbejdsgange. [Foreslå et samarbejde](docs/research-and-collaboration.md) med en overordnet beskrivelse. **Del aldrig personoplysninger eller fortrolige oplysninger.**

[Udviklingsmål](docs/roadmap.md) · [Community-projektet og installation](docs/community-security-research.md) · [Indberet en sårbarhed fortroligt](SECURITY.md)

Dokumentprogrammet er proprietær software. Den eksisterende Apache-2.0-licens gælder for det afgrænsede Community-materiale som beskrevet i [NOTICE](NOTICE) og [LICENSE](LICENSE). Det kommercielle produkt er ikke omfattet.
