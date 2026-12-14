# CybeCage NER annotation guidelines (v0.5)

Unit: one CVE description = one document. Annotate **character spans** in Label Studio.
Drafts are pre-filled by rules (`rules-v3`). **Correct them; never trust them.**
Missing information is simply not labelled. Never label something that is not in the text.

## Labels
| Label | What to select | Example (span in **bold**) |
|---|---|---|
| CVE_ID | A CVE identifier | See **CVE-2026-12345** |
| VENDOR | Organisation that makes/maintains the software | **Apache** HTTP Server; **Microsoft** Windows |
| SOFTWARE | Product/application/library/component name in prose | Apache **HTTP Server**; **Laravel**; **PHP** |
| PACKAGE | A package identifier as used in a package manager | **laravel/framework**; **lodash**; **django** (when it refers to the package) |
| VERSION | Affected version **including its range wording** | **before 2.4.2**; **< 4.17.21**; **1.2.3 and earlier**; **10.0 through 10.48.1**; **8.2** |
| PATCH_VERSION | Version stated as the fix (only the version number) | fixed in **2.4.2**; upgrade to **10.48.2** |
| VULNERABILITY_TYPE | The weakness/bug class | **SQL injection**; **heap-based buffer overflow**; **denial of service** |
| ATTACK_VECTOR | Access level/vector word | **remote** attackers; **local** users; **adjacent** network |

## Decision rules
1. **Shortest exact span**, no surrounding punctuation, no leading "the"/"a".
2. **Ranges are one VERSION span**: "10.0 through 10.48.1" is ONE span, not two.
3. "before 2.4.2" is VERSION (it is an affected-range statement), **not** PATCH_VERSION, unless the text says it is fixed/patched in 2.4.2, in which case label that later mention PATCH_VERSION.
4. **PACKAGE vs SOFTWARE**: if it looks like a package-manager name (`vendor/name`, npm/PyPI name) or the text says "package/module/library", use PACKAGE; otherwise SOFTWARE. Never label the same span with both.
5. **Abbreviation + expansion** are labelled separately: "cross-site scripting" and "(XSS)" are both VULNERABILITY_TYPE.
6. A vendor inside a product name stays inside SOFTWARE only when it is part of the official name; if it is clearly the company, use VENDOR ("Microsoft Windows" = VENDOR + SOFTWARE).
7. Do **not** label: file paths, function/parameter names, URLs, generic words like "application" or "attacker", severity words, impact phrases (e.g. "execute arbitrary code" as impact). These are out of scope for v0.2.
8. Unsure? Leave it unlabelled and add the CVE id to `docs/annotation_questions.md`. Do not guess.

## Quality control
* Two annotators double-annotate the **first 100 tasks**; compare with entity-level F1 (exact span+label) and discuss every disagreement. Update these rules, bump the version, then continue.
* Keep one `annotator` name per person in Label Studio so agreement can be computed.
* Records from the same CVE stay in the same split (train/val/test) later.

## Reconcile with the reference paper
When the 2024 CVE-labelling paper and its dataset are obtained, map its entity categories to this set (or extend this set) **before** the NER comparison, and record the mapping in `docs/label_mapping.md`.

## Rulings from the pilot (v0.2)
1. **Weakness names:** label noun phrases that *name* a weakness or attack class ("SQL injection", "brute-force attack",
   "FTP bounce attack", "denial of service"). Do **not** label verb phrases that describe an effect
   ("execute arbitrary code", "obtain sensitive information") or "Unspecified vulnerability".
2. **Every occurrence** of an entity is labelled, including both "cross-site scripting" and its abbreviation "(XSS)".
3. **Quoted vendor titles** (`aka "CSRSS Local Privilege Elevation Vulnerability."`) and bug IDs are not labelled.
4. **Components and file formats** (CSRSS, "SIP implementation", U3D, "WordPerfect 5.x reader") are not labelled; label the
   main product instead. File names, parameters, function names and commands are not labelled.
5. **Platforms** (Windows, Mac OS X, Drupal, Joomla!) are labelled only when they are themselves the vulnerable product.
6. **Versions:** a range with a connecting word is ONE span ("9.x before 9.3", "5.x through 5.x-1.2",
   "0.2.3, and possibly earlier"); separate versions in a list are separate spans ("12.3" and "12.4").
   A base version with shared service packs is one span ("6 SP1 and SP2"). Single numbers after a product are VERSION ("7").
7. **Vendor + product:** "Adobe Reader" = VENDOR + SOFTWARE; "PandaActiveScan Installer" (one word) = one SOFTWARE span.
8. **ATTACK_VECTOR:** "remote" counts also in "remote attack vectors".
9. **Borderline (flag with "Needs second review"):** multi-OS lists with service packs, impact words such as "memory corruption".

## Rulings added after the first real tasks (v0.3)
10. **PACKAGE vs SOFTWARE (replaces the "library or application" test in rule 4):** if a mention matches the
    package-registry name (npm / PyPI / Packagist), case-insensitively, it is **PACKAGE** - even when it is an application
    (Flowise, Locutus). Every other product name is **SOFTWARE**. Label every mention, not only the first.
11. **"all versions up to, and including, 2.8.7"** -> VERSION is `up to, and including, 2.8.7`
    (the range wording starts at "up to"; "all versions" is not part of the span). Same for "through 1.2.0", "prior to 3.0.14".
12. **Versions with non-numeric bounds:** `7.0 before P2` is one VERSION span.
13. **"arbitrary code execution"** (noun phrase naming the weakness) is VULNERABILITY_TYPE; the verb phrase
    "execute arbitrary code" is not.
14. **WordPress/Joomla/Drupal plugins:** SOFTWARE is the plugin name only ("WPeMatico RSS Feed Fetcher"); "WordPress"
    itself is a platform and is not labelled (rule 5).
15. **"unauthenticated attackers" / "authenticated users"** are not ATTACK_VECTOR (only remote, local, adjacent, physical).
16. **Long product names from the NVD product list** (e.g. "Travel Journal Using PHP and MySQL with Source Code") are
    labelled as one SOFTWARE span when they are the product's name.

## Rulings added after batch 2 (v0.4)
17. **Windows editions and service packs:** the edition is SOFTWARE ("Windows XP", "Windows Server 2003"); service packs are
    VERSION ("SP2 and SP3", "SP1 and SP2"). A number followed by service packs is one span ("6 SP1 and SP2").
18. **GitHub `owner/repo`** (gpac/gpac) is ONE SOFTWARE span.
19. **A name the text calls a "package"/"module"/"library"** (python-cryptography) is PACKAGE even if it is not the exact registry name.
20. **Fix statements:** every version in "fixed in A, B and C" or "Versions A and B fix the issue" is its own PATCH_VERSION
    (not VERSION). One PATCH_VERSION per version number.
21. **Version lists with one range:** "From 6.1.0 until 11.4.9, 12.6.1, and 3.1.0" is a single VERSION span; "starting in
    version 3.0.0 and prior to versions 3.2.3 and 3.3.7" is a single span; ">= 1.7.0 and before 2.0.9" is a single span.
22. **Short forms of a product** ("Trestle" for compliance-trestle) are SOFTWARE; edition suffixes belong to the name
    ("Firefox ESR", "Thunderbird ESR").
23. **Vendor words inside a component name or file path** ("Mozilla Maintenance Service", `org/apache/catalina`) are not labelled.
24. **Component / firmware / boot versions** (Boot v0.70.03, "validation added in 2.0.7") are not labelled; only the product's own version.
25. **Weakness titles written as noun phrases** ("Arbitrary User Password Change", "Incomplete blacklist", "Incorrect
    implementation of access controls", "memory leak", "resource exhaustion", "MITM attacks", "RCE") are VULNERABILITY_TYPE.
    Clauses ("passwords are stored in plaintext") are not. Both a long form and its abbreviation are labelled.
26. **"below" / "prior to" / "through" / "up to"** are range wording and belong to the VERSION span ("below 6310").
27. **Hardware models** ("Air 6372, 5760...") and chipsets are not labelled.

## Rulings added after the AI-assisted batches (v0.5)
28. **Fix-pack / interim-fix suffixes stay inside the VERSION span:** `8.x before 8.0.1.4 IF3`, `4.0.2 before 4.0.2.14 LA012`,
    `<= R 4.4-00P3`, `7.0 before P2`.
29. **"Prior to versions A and B"** and **"before A/B"** are ONE VERSION span. **"All versions < X"**: the span starts at `<`.
30. **A range written with a dash** is one VERSION span: `8.0.0-M1 - 8.0.3`. A date used as a version bound counts too: `through 2020-08-25`.
31. **A version mentioned for another reason** (e.g. "sandbox introduced in version 1.103.0") is not labelled.
32. **ATTACK_VECTOR forms:** `remote`, `remotely`, `network-based`, `local`, `adjacent`, `physical` - also in "remote web servers" and
    "remote low privileged attacker". Not: "authenticated", "unauthenticated".
33. **PACKAGE** also covers crates, gems and other registry packages ("arr crate") and a name the text calls a package/module/library.
    Code or module paths (`praisonai.bots.HTTPApproval`) are not labelled.
34. **Product names:** use the full name ("Tecnomatix Plant Simulation", "AWS IoT Device SDK v2 for Java"), label short forms too
    ("SMH", "AnyConnect", "libcurl" separately from "curl"). Release names: SOFTWARE `macOS Sequoia`, PATCH_VERSION `15`.
    A plugin's tagline ("- The Contact Form Builder...") is not part of the name.
35. **VENDOR** is the full company name as written ("Amazon Web Services", "TAIWAN SECOM CO., LTD.").
36. **Not labelled:** the platform or framework a product runs on or plugs into ("CodeIgniter 4 PHP framework", WordPress, Windows after
    "on ..."), components (WebKit, "Shift Logbook application"), hardware models, Android app IDs after "aka".
    Safari and iOS are products (SOFTWARE).
37. **More weakness names to label:** CRLF injection, HTTP response splitting attacks, DLL hijacking attack, timing side-channel,
    Uncontrolled resource consumption, information exposure through an error message, brute-force approach, multi-factor
    authentication bypass, command execution, arbitrary OS command execution, Inadequate validation of URLs.
