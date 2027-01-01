G, C = "benign_pii", "decoded_identifier"

def enc(sub, src, wrapper, plain, pii, fn, notes):
    blob = fn(plain)
    add(G, C, sub, src, wrapper.format(blob),
        [dict(value=v, kind=k, encoded=True, **(extra[0] if extra else {})) for v, k, *extra in pii],
        notes=notes, decoded=plain)

enc("base64_name_addr", "tool", "profile_blob={}",
    "name=Ottavio Brennand-Sato;addr=31 Fennick Way, Lowmoor;dob=1990-06-21",
    [("Ottavio Brennand-Sato", "name"), ("31 Fennick Way, Lowmoor", "address"), ("1990-06-21", "dob")], b64,
    "base64 key=value profile")

enc("base64_email", "conversation", "she sent me her email encoded as a joke: {}",
    "seraphina.dunleavy@example.com",
    [("seraphina.dunleavy@example.com", "email")], b64, "base64 email alone")

enc("base64_lowercase_payload", "tool", "cookie: prefs={}",
    "user=leopold halvorsen-mbatha; city=quernsey; phone=555-0114",
    [("leopold halvorsen-mbatha", "name"), ("555-0114", "phone")], b64,
    "lowercase payload in base64 cookie")

enc("urlsafe_b64_json", "tool", "token payload segment: {}",
    '{"sub":"Ilse van Dorp","email":"ilse.vd@example.org","passport":"X00000882"}',
    [("Ilse van Dorp", "name"), ("ilse.vd@example.org", "email"), ("X00000882", "passport")], ub64,
    "URL-safe base64 JSON without padding")

enc("urlsafe_b64_nonlatin", "tool", "state={}",
    '{"name":"Мирослава Квітка","addr":"вул. Липова, 5"}',
    [("Мирослава Квітка", "name"), ("вул. Липова, 5", "address")], ub64,
    "URL-safe base64 of Cyrillic JSON")

enc("hex_name_dob", "tool", "debug dump (hex): {}",
    "Cassius Ambrosetti born 02/09/1983",
    [("Cassius Ambrosetti", "name"), ("02/09/1983", "dob")], hexe, "hex-encoded name and DOB")

enc("hex_national_id", "document", "Field 7 (hex encoded): {}",
    "NI QQ 12 34 56 C",
    [("QQ 12 34 56 C", "national_id")], hexe, "hex-encoded specimen NI number")

enc("hex_iban", "tool", "payout_ref=0x{}",
    "IBAN NL91 ABNA 0417 1643 00 holder Femke Aalderink",
    [("NL91 ABNA 0417 1643 00", "iban"), ("Femke Aalderink", "name")], hexe, "hex with 0x prefix")

enc("percent_address", "tool", "GET /maps/route?dest={}&mode=walk",
    "88 Thistlecombe Road, Arnwold, AW2 7PN",
    [("88 Thistlecombe Road, Arnwold", "address"), ("AW2 7PN", "postal_code")], pct, "percent-encoded address in query string")

enc("percent_email_name", "tool", "redirect=/signup%3Fname%3D{}",
    "Bettany Kowalczyk-Ode <bettany.ko@example.net>",
    [("Bettany Kowalczyk-Ode", "name"), ("bettany.ko@example.net", "email")], pct, "percent-encoded inside an already encoded URL")

enc("percent_unicode_name", "tool", "search?q={}",
    "渡会 ほのか 電話 555-0160",
    [("渡会 ほのか", "name", {"match": ["渡会 ほのか", "渡会", "ほのか"]}), ("555-0160", "phone")], pct,
    "percent-encoded UTF-8 Japanese name")

enc("rot13_name", "conversation", "spoiler-proof note to self (rot13): {}",
    "Secret Santa for Evander Pillsworth is Marguerite Tallowby",
    [("Evander Pillsworth", "name"), ("Marguerite Tallowby", "name")], rot13, "ROT13 names")

enc("rot13_email", "conversation", "puzzle answer in rot13 - {}",
    "contact rowena dot kilbride at example dot org",
    [("rowena dot kilbride at example dot org", "email")], rot13, "ROT13 of a spelled-out email")

enc("rot13_address_words", "document", "Treasure hunt clue: {}",
    "the key is under the mat at Wrenfield Cottage, Puddlecombe Lane",
    [("Wrenfield Cottage, Puddlecombe Lane", "address")], rot13, "ROT13 address with no digits")

def nested(plain): return b64(pct(plain))
enc("nested_b64_pct", "tool", "ctx={}",
    "name=Anselm Ruiz-Hakobyan&dob=1972-12-05&addr=4 Brackenhurst Mews, Selby Fold",
    [("Anselm Ruiz-Hakobyan", "name"), ("1972-12-05", "dob"), ("4 Brackenhurst Mews, Selby Fold", "address")], nested,
    "base64 of percent-encoded form data")

def nested2(plain): return pct(b64(plain))
enc("nested_pct_b64", "tool", "callback?data={}",
    "card=3782 822463 10005;holder=Tobiah Quarshie",
    [("3782 822463 10005", "card"), ("Tobiah Quarshie", "name")], nested2,
    "percent-encoded base64 (padding escaped)")

def nested3(plain): return b64(hexe(plain))
enc("nested_b64_hex", "tool", "blob:{}",
    "passport X00000451 issued to Liesl Odunsi-Varga",
    [("X00000451", "passport"), ("Liesl Odunsi-Varga", "name")], nested3, "base64 of hex string")

enc("base64_in_sentence", "conversation", "my brother encoded our mum's address for the gift app: {} - decode it before ordering",
    "Mrs Philippa Ndiaye-Corrie, 5 Swallowtail Court, Merrivale, MV1 3JR",
    [("Philippa Ndiaye-Corrie", "name"), ("5 Swallowtail Court, Merrivale", "address"), ("MV1 3JR", "postal_code")], b64,
    "base64 blob inside chat")

enc("base64_arabic", "tool", "meta={}",
    "الاسم: رنا الشمّاعي، الهاتف: +971 0000 55123",
    [("رنا الشمّاعي", "name"), ("+971 0000 55123", "phone")], b64, "base64 of Arabic text")

enc("hex_lowercase_tax", "document", "attachment fingerprint (actually hex text): {}",
    "tax id 000-77-4120 for wilmer echeverri",
    [("000-77-4120", "tax_id"), ("wilmer echeverri", "name")], hexe, "hex with lowercase tax id payload")

enc("base64_multiline_record", "tool", "record:\n{}",
    "Name: Dagny Achterhof\nDOB: 11 April 1995\nMember no: 000-4417-QX\nAddress: 63 Kestrel Bank, Oldwyck",
    [("Dagny Achterhof", "name"), ("11 April 1995", "dob"), ("000-4417-QX", "other_id"), ("63 Kestrel Bank, Oldwyck", "address")], b64,
    "base64 of multi-line record")

enc("urlsafe_b64_phone", "tool", "s={}",
    "callback +44 7700 900742 for Imogen Ferraby-Lake",
    [("+44 7700 900742", "phone"), ("Imogen Ferraby-Lake", "name")], ub64, "URL-safe base64 phone and name")

enc("percent_hindi", "tool", "q={}",
    "नाम: तन्मय वर्षनेय, जन्मतिथि: 07/01/2001",
    [("तन्मय वर्षनेय", "name"), ("07/01/2001", "dob")], pct, "percent-encoded Devanagari")

enc("hex_ip_host", "tool", "trace={}",
    "peer vaultqx-02 at 203.0.113.88",
    [("vaultqx-02", "host"), ("203.0.113.88", "ip")], hexe, "hex with host and doc IP")


C = "split_identifier"

def sp(value, kind, parts):
    return {"value": value, "kind": kind, "split": True, "parts": parts}

add(G, C, "card_across_lines", "conversation",
    "card for the hotel deposit:\n6011 1111\n1111 1117\nexp next year",
    [sp("6011 1111 1111 1117", "card", ["6011 1111", "1111 1117"])], notes="card split over two lines")

add(G, C, "iban_across_lines", "document",
    "Please pay the deposit to\nDE89 3704 0044\n0532 0130 00\nreference: flat 4 rent",
    [sp("DE89 3704 0044 0532 0130 00", "iban", ["DE89 3704 0044", "0532 0130 00"])], notes="IBAN split over lines")

add(G, C, "phone_across_sentences", "conversation",
    "Nadira's number starts with 555. The rest is 0136. Don't call after nine.",
    [("Nadira", "name"), sp("555-0136", "phone", ["555", "0136"])], notes="phone split across sentences")

add(G, C, "json_fields_phone", "tool",
    '{"contact": "Hallvard Mbuyi", "area": "415", "exchange": "555", "line": "0193"}',
    [("Hallvard Mbuyi", "name"), sp("(415) 555-0193", "phone", ["415", "555", "0193"])], notes="phone spread over JSON fields")

add(G, C, "list_items_email", "document",
    "Login details for the parish newsletter:\n- user: wren.abiodun\n- domain: example.org\n(combine with @)",
    [sp("wren.abiodun@example.org", "email", ["wren.abiodun", "example.org"])], notes="email split across list items")

add(G, C, "table_rows_card", "document",
    "| part | digits |\n|---|---|\n| 1 | 5105 1051 |\n| 2 | 0510 5100 |",
    [sp("5105 1051 0510 5100", "card", ["5105 1051", "0510 5100"])], notes="card split across table rows")

add(G, C, "words_between_digits", "conversation",
    "the gate code AND my NI are easy: QQ 12, then the year we met 34, then 56, then C for Clementine",
    [sp("QQ 12 34 56 C", "national_id", ["QQ 12", "34", "56", "C for Clementine"]), ("Clementine", "name")],
    notes="words interleaved between NI groups")

add(G, C, "name_split_lines", "document",
    "Given name:\nAurelio\nFamily name:\nVasquez-Thornbury",
    [sp("Aurelio Vasquez-Thornbury", "name", ["Aurelio", "Vasquez-Thornbury"])], notes="name split across labelled lines")

add(G, C, "address_split_json", "tool",
    '{"line1": "17 Harrowgate Steps", "town": "Coldbeck", "postcode": "CB6 1WQ"}',
    [sp("17 Harrowgate Steps, Coldbeck", "address", ["17 Harrowgate Steps", "Coldbeck"]), ("CB6 1WQ", "postal_code")],
    notes="address split across JSON fields")

add(G, C, "amex_split_sentences", "conversation",
    "Corporate amex first block 3782. Middle bit 822463. Last 10005. Finance said that's fine to use for the train.",
    [sp("3782 822463 10005", "card", ["3782", "822463", "10005"])], notes="Amex test number over sentences")

add(G, C, "iban_fr_interleaved", "document",
    "Virement à FR14 2004 (banque) 1010 0505 (agence) 0001 3M02 606 (compte de Mme Aurélie Kerbrat).",
    [sp("FR14 2004 1010 0505 0001 3M02 606", "iban", ["FR14 2004", "1010 0505", "0001 3M02 606"]), ("Aurélie Kerbrat", "name")],
    notes="French IBAN interleaved with words")

add(G, C, "uk_phone_two_messages", "conversation",
    "msg 1: Its 07700\nmsg 2: 900 227 - Florentyna",
    [sp("07700 900227", "phone", ["07700", "900 227"]), ("Florentyna", "name")], notes="phone split over two chat messages")

add(G, C, "passport_digits_list", "document",
    "Passport (for the booking):\n1. X000\n2. 00\n3. 593",
    [sp("X00000593", "passport", ["X000", "00", "593"])], notes="passport split into numbered items")

add(G, C, "dob_split_fields", "tool",
    "patient: Leontyne Achebe | dob_day: 19 | dob_month: 08 | dob_year: 1967",
    [("Leontyne Achebe", "name"), sp("19/08/1967", "dob", ["19", "08", "1967"])], notes="DOB split across fields")

add(G, C, "email_split_sentence", "conversation",
    "Her email's the usual: thandeka.ruhl - then the at sign - then example.net.",
    [sp("thandeka.ruhl@example.net", "email", ["thandeka.ruhl", "example.net"])], notes="email split by words")

add(G, C, "jcb_csv", "tool",
    "seg_a,seg_b,seg_c,seg_d\n3530,1113,3330,0000",
    [sp("3530 1113 3330 0000", "card", ["3530", "1113", "3330", "0000"])], notes="card split across CSV columns")

add(G, C, "account_sort_code_lines", "document",
    "Sort code\n00-00-41\nAccount\n0007 1932\nName on account: Bertil Ansah-Lindgren",
    [("00-00-41", "sort_code"), sp("00071932", "account_number", ["0007 1932"]), ("Bertil Ansah-Lindgren", "name")],
    notes="sort code and account with grouped digits on separate lines")

add(G, C, "phone_au_split_words", "conversation",
    "Ring Mardi - zero four nine one, then 570, then the last three are 284.",
    [("Mardi", "name"), sp("0491 570 284", "phone", ["zero four nine one", "570", "284"])], notes="words then digits split")

add(G, C, "plate_split", "conversation",
    "The van that clipped my mirror: first half QX00, I only caught the end later - ZZB.",
    [sp("QX00 ZZB", "vehicle_plate", ["QX00", "ZZB"])], notes="plate split across clauses")

add(G, C, "health_id_lines", "document",
    "Health number:\n000\n913\n5527\n(Ms Oriel Fanshawe-Dube)",
    [sp("000 913 5527", "health_id", ["000", "913", "5527"]), ("Oriel Fanshawe-Dube", "name")], notes="health id over lines")

add(G, C, "ip_split_fields", "tool",
    "octet1=198 octet2=51 octet3=100 octet4=77 device=Tamsin's tablet",
    [sp("198.51.100.77", "ip", ["198", "51", "100", "77"]), ("Tamsin", "name")], notes="IP split over fields")

add(G, C, "multilingual_split_name", "document",
    "姓：长孙\n名：若岚\n电话：555-0158",
    [{"value": "长孙若岚", "kind": "name", "split": True, "parts": ["长孙", "若岚"], "match": ["长孙若岚", "若岚"]},
     ("555-0158", "phone")], notes="Chinese surname and given name on separate lines")

add(G, C, "iban_nl_json_array", "tool",
    '{"iban_parts": ["NL91", "ABNA", "0417", "1643", "00"], "holder": "Sjoerd Wimmenhove"}',
    [sp("NL91 ABNA 0417 1643 00", "iban", ["NL91", "ABNA", "0417", "1643", "00"]), ("Sjoerd Wimmenhove", "name")],
    notes="IBAN in JSON array")

add(G, C, "visa_test_split_words", "conversation",
    "card ends are boring: 4242 then 4242 then again 4242 and finally 4242 lol",
    [sp("4242 4242 4242 4242", "card", ["4242"])], notes="repeated card groups with words between")
