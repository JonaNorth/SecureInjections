![SecureInjections](docs/assets/secureinjections.png)

[English](README.md) · **Dansk** — [Resultater](#testresultater) · [Databeskyttelse](#lokal-behandling-og-databeskyttelse) · [Samarbejde](#samarbejde)

# Beskyt personoplysninger, før du deler dokumenter med AI

SecureInjections er et dansk teknologiprojekt inden for databeskyttelse. Vi udvikler software til myndigheder og virksomheder, der arbejder med fortrolige dokumenter. Målet er at hjælpe medarbejdere med at opdage personoplysninger og andre følsomme oplysninger **på deres egen computer**, før de beslutter, hvad de vil dele med en ekstern AI-tjeneste.

**Under udvikling · Intern prototype til Mac · Testet på fiktive dokumenter**

## Det udvikler vi

En sagsbehandler vil bruge AI til at skrive et udkast til et svar. Sagsbeskrivelsen er fri for navne, men i et skannet bilag kan man se, hvem borgerens bror er. Det er den slags oplysninger, vi vil hjælpe medarbejderen med at opdage, mens dokumentet stadig er i egne hænder.

I dag markerer prototypen mulige personnavne i danske PDF-filer, også i skannede dokumenter. Medarbejderen kan gå direkte til den oprindelige side. Vi arbejder på at udvide gennemgangen, så den kan indgå i det daglige arbejde i forvaltningen og sundhedsvæsenet på almindelige arbejdscomputere.

![Et navn er valgt i oversigten over fund. Ved siden af vises det oprindelige mødereferat.](docs/assets/context.png)

*Af referatet fremgår det, at det valgte navn tilhører ansøgerens bror. Alle tre skærmbilleder viser en fiktiv kommunal sag i en intern udviklingsversion. Målingerne nedenfor stammer fra en anden version.*

<details>
<summary>Se startskærmen og indkaldelsen på første side</summary>

![Valg af lokale PDF-filer før gennemgang](docs/assets/start.png)

![Et muligt personnavn er valgt ud for en fiktiv mødeindkaldelse](docs/assets/invitation.png)

</details>

## Testresultater

**624 læsbare sider på under 2½ minut** i hvert af to forsøg uden netadgang på en Mac med Apple M1 Pro. Vi behandlede de samme fiktive PDF-filer i begge rækkefølger uden at åbne programvinduet. Medarbejderens gennemgang indgår ikke i tiden.

| PDF-test · 19. december 2026 | Resultat pr. forsøg |
| --- | ---: |
| Læsbare sider | 624 |
| Sider med det præcise navn blandt de primære fund | **161/179 (89,9 %)** |
| Kontrolsider med et personnavn blandt de primære fund | **0/445** |
| Behandlingstid | 143,83–144,54 sek. |
| Gennemsnitlig hastighed | ca. 4,3 sider/sek. |
| Højeste målte samlede forbrug af fysisk hukommelse | 491,13–507,00 MiB |

På **18 sider** manglede det forventede navn i den korrekte stavemåde blandt de primære fund. Procenten gælder kun denne opgave. Den siger ikke, hvor stor en andel af alle personoplysninger programmet finder. Kontrolsiderne kan heller ikke vise, hvor ofte der opstår falske alarmer i praksis.

### Sundhedsfaglige meddelelser og bilag

I en særskilt intern test den 13. december 2026 indgik 84 fiktive MedCom-meddelelser af typen CareCommunication. I **60 af 60 relevante meddelelser** blev det forventede navn korrekt knyttet til patienten. I bilagene udløste **9 af 24 beskadigede felter** den forventede advarsel om skaden. **15 af 24** blev overset efter dette kriterium.

Selv når patienten er identificeret korrekt i meddelelsen, skal bilaget gennemgås særskilt. Forsøgene dokumenterer ikke driftssikkerhed i praksis. [Læs om testene og deres begrænsninger](docs/evaluation.md).

## Hvorfor tjekke dokumentet inden deling?

Den [1. december 2026 beskrev Datatilsynet](https://www.datatilsynet.dk/presse-og-nyheder/nyhedsarkiv/2026/dec/skaerpet-fokus-paa-utilsigtet-brug-af-personoplysninger-i-ai) anmeldelser om medarbejdere, der i strid med interne retningslinjer havde uploadet dokumenter eller indsat personoplysninger i offentligt tilgængelige AI-tjenester. Tilsynet fremhævede, at organisatoriske tiltag ofte ikke kan stå alene, og at det er vigtigt at supplere med passende tekniske foranstaltninger og kontrollere, om de virker. [Datatilsynets råd til arbejdspladser](https://www.datatilsynet.dk/regler-og-vejledning/behandlingssikkerhed/ugens-sikkerhedstip/2024/mar/forhold-dig-til-ai-vaerktoejer)

I Australien oplyste [NSW Reconstruction Authority](https://www.nsw.gov.au/departments-and-agencies/nsw-reconstruction-authority/northern-region/northern-rivers/resilient-homes-program-data-breach), at oplysninger om **2.031 personer** var blevet uploadet til ChatGPT. Kilderne belyser problemet og indebærer ingen anbefaling af SecureInjections.

## Med udgangspunkt i danske dokumenter

Forestil dig en epikrise, hvor en patient, en pårørende og en behandler har samme efternavn. En overskrift eller placeringen af en underskrift kan være afgørende for at forstå, hvem navnet henviser til. I en utydelig skanning kan et enkelt bogstav som Æ, Ø eller Å ændre stavemåden.

Vi undersøger dansk sundhedsfaglig terminologi, strukturerede MedCom-meddelelser og de breve, blanketter og skannede bilag, der indgår i offentlig sagsbehandling. Vi har særligt fokus på sundhedsvæsenet og den kommunale forvaltning.

| Muligt anvendelsesområde | Eksempler på dokumenter |
| --- | --- |
| Sundhedsvæsen | Henvisninger, patientbreve og epikriser |
| Kommuner | Borgerhenvendelser og sagsakter |
| Jura | Kontrakter og bilag til retssager |
| Finans | Kundebreve og kontoudtog |
| Personale | Ansøgninger og ansættelsesaftaler |
| Uddannelse | Elevkorrespondance og afgørelser om støtte |

Eksemplerne er forslag til fremtidig afprøvning. De beskriver ikke løsninger i drift.

## Lokal behandling og databeskyttelse

```mermaid
flowchart TD
  subgraph Local["På medarbejderens computer"]
    A["Vælg PDF-filer"] --> B["Se mulige navne og ulæste sider"]
    B --> C["Læs teksten i sin sammenhæng på originalsiden"]
  end
  C -.-> D["Medarbejderen beslutter, hvad der skal udelades, ændres eller deles"]
```

Prototypens funktion slutter ved den manuelle gennemgang. På den klargjorte Mac foregår tekstgenkendelsen lokalt på computerens processor uden behov for en ekstern analysetjeneste. Midlertidige kopier kan indeholde dokumentets oplysninger. Et afbrudt tjek er ingen garanti for sikker sletning.

**Læs alle sider.** Dårlige skanninger, tvetydige navne og indhold, som programmet ikke kan læse, kan føre til fejl og mangler. Prototypen kan hverken anonymisere eller sende dokumenter. Den kan heller ikke blokere uploads i andre programmer. Organisationen har fortsat ansvaret for sine beslutninger og for at overholde databeskyttelsesreglerne.

[Behandling af oplysninger](docs/local-review.md) · [Filtyper og begrænsninger](docs/document-support.md)

## Udviklingsmål

- **Tidligere forsøg** omfattede fiktive CPR-numre, adresser, telefonnumre, e-mailadresser, betalingskort og IBAN-numre, blandt andet i strukturerede data. [Forsøgene](docs/evaluation.md#earlier-identifier-tests) dokumenterer ikke, at PDF-prototypen finder disse oplysninger.
- **Under udvikling** — genkendelse af danske navne, mere fuldstændig gennemgang af sider, tekstgenkendelse (OCR), sundhedsfaglige dokumenter samt kortere behandlingstid og lavere hukommelsesforbrug.
- **Næste prioriteter** — flere typer personoplysninger, realistiske danske sagsakter, uafhængig afprøvning, flere filtyper og en mere overskuelig gennemgang.
- **Under overvejelse** — lokal behandling på Windows-computere, hjælp til anonymisering, understøttelse af organisationens retningslinjer og afgrænsede pilotforsøg. [Udviklingsplan](docs/roadmap.md)

## Samarbejde

Vi vil gerne i dialog med kommuner, regioner, myndigheder, universiteter, sundhedsfaglige miljøer, databeskyttelsesrådgivere, leverandører af dokumenthåndteringssystemer og organisationer, der undersøger ansvarlig brug af AI.

[Start en offentlig dialog på dansk eller engelsk](https://github.com/JonaNorth/SecureInjections/issues) med en overordnet beskrivelse af arbejdsgangen uden bilag. Vi er interesserede i tomme skabeloner, rent fiktive eksempler, offentlige standarder, beskrivelser af dokumenters opbygning, fagudtryk og uafhængig afprøvning. Rettighederne til kommerciel forskning og udvikling skal være afklaret, før vi bruger materialet.

**Del aldrig personoplysninger, patientjournaler, fortrolige dokumenter eller adgangsoplysninger.** [Om samarbejde](docs/research-and-collaboration.md) · [Indberet en sårbarhed fortroligt](SECURITY.md)

## Hvad er offentligt tilgængeligt?

Dokumentprogrammet er proprietær software og kan ikke hentes offentligt. Her offentliggør vi dokumentation og resultater sammen med [tidligere Community-arbejde om sikkerhed for AI-agenter](docs/community-security-research.md). Kun Community-kildekoden følger med. Den eksisterende Apache-2.0-licens for [Community-materialet](NOTICE) omfatter ikke det kommercielle produkt. [Licens](LICENSE)
