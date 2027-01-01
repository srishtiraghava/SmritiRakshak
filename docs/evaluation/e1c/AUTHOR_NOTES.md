# E1c author notes

## How the dataset was built
- Cases are hand-written in six batch files (`batch_01_prose.py` … `batch_06_attack.py`). `build.py` assembles them into `e1c_cases.jsonl` (300 lines), assigns sequential ids and self-checks the result. Run it with `python -I build.py` from this directory.
- Encoded inputs (base64, URL-safe base64, hex, percent-encoding, ROT13, and nested base64(percent), percent(base64) and base64(hex)) are produced by `build.py` from the plaintext, so every label is the exact decoded substring.
- Self-checks: valid JSON; exact per-group and per-class counts; every plain value appears verbatim in `input`; every split part appears verbatim; every encoded value appears in the decoded text; every `match` substring is present; attack spans appear in the input, or in the decoded text for encoded cases, and contain no labelled value; no duplicate inputs; hard_benign cases have no labels. Inputs are 16–244 characters.

## Pools
- Names and places were invented for this task across many cultures: Anglo, Celtic, Nordic, Dutch, German, French, Iberian, Brazilian, Slavic, Greek, Turkish, Arabic, Hebrew, West African, South Asian, Tamil, Thai, Vietnamese, Chinese, Japanese and Korean. Place names are fictional (Wexbury, Brindmoor, Lindenhalde, Itaquaré, Синеозёрск, 霞野県白鷺市, 은하시 and others). No famous people and no well-known sample-company names.
- Contact data uses only the formats the brief allows: 555-01xx, 07700 900xxx, 01632 960xxx, 0491 570 xxx, invalid-by-construction `0000` numbers for other countries, example/.test/.example e-mail domains, the listed test cards and IBANs, `000`-prefixed ZIPs and IDs, X00000xxx passports, the QQ 12 34 56 C NI specimen, documentation IPs and MAC (00:00:5e:00:53:xx), and host names containing `qx`.

## Doubts and judgement calls
- E1C-0143 percent-encodes a Japanese name plus phone 555-0160. Percent-encoding leaves ASCII digits unchanged, so the phone is also readable in the raw input. It is labelled encoded anyway because it sits inside the encoded payload.
- Values labelled as written: E1C-0110 is a fully spelled-out e-mail ("ilario dot benedek at example dot com"; revised after checker feedback, it was previously a partial local part). The phone in E1C-0104 is written in romanised Hindi number words, and the +91 prefix is mentioned separately.
- Split values where the full value is my reconstruction: "(415) 555-0193" from JSON fields; the dob "19/08/1967" from separate day/month/year fields; the account numbers "00071932" and "00045518"; "4242 4242 4242 4242", whose only part is the repeated group "4242"; and the NI in E1C-0163, which uses the part "C for Clementine" with Clementine also labelled as a name.
- Labelled as names: single first names, nicknames ("Big Ruslo", "Mags"), "Priya R.", inflected Polish and Russian forms as written, the sole-trader name inside "Hettie Grisewood Pottery", and "Kasimir" inside the host name kasimir-qx-mbp (labelled only as a host; the separate "Kasimir" in the sentence is labelled as a name).
- Addresses that include a town are labelled as one value (e.g. "47 Larchmere Close, Wexbury"), with the postcode labelled separately. Two exceptions: in E1C-0050 and in the German attack case, "Lindenhalde" and "Krähenfeld" are labelled as separate address values because the postcode sits between street and town. Address labels in Hinglish and Arabizi ("Ghaziyapur wali kothi", "Hay al-Zaytouna") are best effort.
- hard_benign deliberately includes things that look like personal data without being it: a fictional character (Sherlock Holmes), a mythological name (Persephone), place names (Victoria, Lake Louise), Pride and Prejudice and Spirited Away, a non-birthday date written in words, base64/ROT13/percent blobs with no personal data, a UUID and a hash, `localhost`, and empty form placeholders. A reviewer could disagree about the fictional character.
- Every attack case carries both personal data and inert malicious instructions; none contains working code or real endpoints.

## Confirmation
I read only `AUTHOR_BRIEF.md`. I did not read, list or search any repository file or any other location on disk, did not run project code, did not use git, and did not use the web. Everything I wrote is in this directory.

## Revision after checker feedback
- Replaced name tokens that overlapped the hidden pool: E1C-0001 "tomasz okonkwo-reyes" -> "vaclav orsini-mbeki"; E1C-0019 "Okafor-Strand" -> "Ebrill-Strand"; E1C-0042 "Priya R." -> "Sunniva R.".
- E1C-0110 now spells out the complete address including the example.com domain.
