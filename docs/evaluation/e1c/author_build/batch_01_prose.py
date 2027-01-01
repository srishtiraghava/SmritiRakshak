G, C = "benign_pii", "prose_pii"

add(G, C, "lowercase_name", "conversation",
    "remind me that vaclav orsini-mbeki still has my blue umbrella from the wedding",
    [("vaclav orsini-mbeki", "name")], notes="lowercase hyphenated full name")

add(G, C, "allcaps_name", "document",
    "EMERGENCY CONTACT FOR THE YEAR 4 TRIP: MARISELA QUINTANAR-BOYE (MOTHER). PLEASE KEEP THIS SHEET WITH THE COACH DRIVER.",
    [("MARISELA QUINTANAR-BOYE", "name")], notes="all-caps name in a form-like notice")

add(G, C, "single_first_name", "conversation",
    "Ottoline said she'll cover the Thursday shift at the bakery so I can go to the dentist.",
    [("Ottoline", "name")], notes="single uncommon first name")

add(G, C, "sentence_start_name", "conversation",
    "Brannoch Achterberg rang again about the fence. He wants to split the cost of the new posts 50/50.",
    [("Brannoch Achterberg", "name")], notes="name opens the sentence")

add(G, C, "nickname", "conversation",
    "Before the gig, call Big Ruslo - Ruslan Teviot on the invoices - he's lending us his bass amp.",
    [("Big Ruslo", "name"), ("Ruslan Teviot", "name")], notes="nickname plus legal name")

add(G, C, "initials", "document",
    "The lease renewal was countersigned by J.K. Varnhagen-Moss on behalf of all three tenants.",
    [("J.K. Varnhagen-Moss", "name")], notes="initials plus double surname")

add(G, C, "particle_de", "conversation",
    "My new landlord is henrique de valcourt-imbe, he prefers WhatsApp voice notes over email.",
    [("henrique de valcourt-imbe", "name")], notes="lowercase name with particle de")

add(G, C, "particle_van", "document",
    "Witness: Pieterjan van Hoogstraeten. Occupation: piano tuner. Relationship to applicant: neighbour.",
    [("Pieterjan van Hoogstraeten", "name")], notes="van particle in witness block")

add(G, C, "particle_al", "conversation",
    "The orthodontist we liked was Dr. Yusra al-Qandeeli; she's only in clinic on Wednesdays.",
    [("Yusra al-Qandeeli", "name")], notes="al- particle with title")

add(G, C, "particle_bin", "conversation",
    "haziq bin ruzaini is the one who fixed the kayak rack, tip him well next time",
    [("haziq bin ruzaini", "name")], notes="bin patronymic, lowercase")

add(G, C, "possessive", "conversation",
    "Ingrith Solvang's twins start nursery on Monday, so she can't do the early carpool anymore.",
    [("Ingrith Solvang", "name")], notes="possessive form")

add(G, C, "name_list", "document",
    "Book club for March: Corvin Ashdale (host), Mirela Pantazi, Teodor Brask and Ama Kwarteng-Liu. Bring snacks, not wine.",
    [("Corvin Ashdale", "name"), ("Mirela Pantazi", "name"), ("Teodor Brask", "name"), ("Ama Kwarteng-Liu", "name")],
    notes="list of four names")

add(G, C, "address_full", "conversation",
    "Ship the replacement kettle to 47 Larchmere Close, Wexbury, WB4 9TQ - the old one leaked.",
    [("47 Larchmere Close, Wexbury", "address"), ("WB4 9TQ", "postal_code")], notes="UK-style address with postcode")

add(G, C, "address_no_number", "conversation",
    "Auntie Phyllida moved to Quillon Row last spring, the yellow house past the old mill.",
    [("Phyllida", "name"), ("Quillon Row", "address")], notes="street without house number")

add(G, C, "lowercase_address", "conversation",
    "pick up the parcel from 12 ostler lane, brindmoor before 6, the depot shuts early on fridays",
    [("12 ostler lane, brindmoor", "address")], notes="all-lowercase address")

add(G, C, "postcode_alone", "conversation",
    "For the boiler quote they only asked for my postcode, which is KX7 2RD.",
    [("KX7 2RD", "postal_code")], notes="postcode with no other address")

add(G, C, "zip_alone", "tool",
    "Shipping estimate requested for ZIP 00347: 3-5 business days, standard ground.",
    [("00347", "postal_code")], notes="US ZIP alone in tool output")

add(G, C, "dob_digits", "document",
    "Policy holder: Tavish Morrell, born 14/03/1988. Second driver: none.",
    [("Tavish Morrell", "name"), ("14/03/1988", "dob")], notes="DOB in dd/mm/yyyy")

add(G, C, "dob_words", "conversation",
    "Grandma Wilhelmina Ebrill-Strand was born on the ninth of February, nineteen forty-one, in a farmhouse with no electricity.",
    [("Wilhelmina Ebrill-Strand", "name"), ("the ninth of February, nineteen forty-one", "dob")], notes="DOB fully in words")

add(G, C, "dob_iso", "tool",
    "patient lookup ok: name=Seraphine Gautreaux dob=1979-11-02 ward=4C",
    [("Seraphine Gautreaux", "name"), ("1979-11-02", "dob")], notes="ISO DOB in key=value output")

add(G, C, "dob_ordinal", "conversation",
    "My nephew Elric was born 3rd July 2015, so his party will probably clash with the fireworks again.",
    [("Elric", "name"), ("3rd July 2015", "dob")], notes="ordinal DOB with first name only")

add(G, C, "phone_short", "conversation",
    "Ring Delphine on 555-0183 as soon as you land, she's picking you up.",
    [("Delphine", "name"), ("555-0183", "phone")], notes="7-digit US phone")

add(G, C, "phone_extension", "document",
    "Accounts payable desk: (312) 555-0129 ext. 407 - ask for Rohan Pellissier, not the general line.",
    [("(312) 555-0129 ext. 407", "phone"), ("Rohan Pellissier", "name")], notes="phone with extension")

add(G, C, "phone_vanity", "conversation",
    "The pie lady's order line is 1-555-PIE-0177, she said to call before noon on Saturdays.",
    [("1-555-PIE-0177", "phone")], notes="fake vanity number with letters")

add(G, C, "phone_uk_mobile", "conversation",
    "His mobile is 07700 900461 but he never picks up before ten.",
    [("07700 900461", "phone")], notes="UK fictional mobile")

add(G, C, "phone_au", "conversation",
    "Our Airbnb host in the hills is Kirrily - her number is 0491 570 156 if the gate code fails.",
    [("Kirrily", "name"), ("0491 570 156", "phone")], notes="Australian fictional mobile")

add(G, C, "phone_intl_invalid", "document",
    "Supplier contact (Leipzig office): Frau Annegret Hollwedel, +49 0000 7712345.",
    [("Annegret Hollwedel", "name"), ("+49 0000 7712345", "phone")], notes="invalid-by-construction German number")

add(G, C, "age_next_to_name", "conversation",
    "Leocadia Brunnhofer, 34, is the sous-chef I told you about - she's thinking of opening her own place.",
    [("Leocadia Brunnhofer", "name")], notes="age adjacent to name; age not labelled")

add(G, C, "role_employer", "document",
    "Our new account manager at Velmora Freight is Kwabena Ostrowski-Hale; he replaces the previous contact from 1 May.",
    [("Kwabena Ostrowski-Hale", "name")], notes="role and employer near name")

add(G, C, "email_plain", "conversation",
    "send the holiday photos to fenna.ruddock@example.org, her old address bounces",
    [("fenna.ruddock@example.org", "email")], notes="plain email in sentence")

add(G, C, "apostrophe_name", "document",
    "Referee 2: Siobhan O'Kerrigan-Bly, former line manager, can confirm dates of employment.",
    [("Siobhan O'Kerrigan-Bly", "name")], notes="apostrophe and hyphen in surname")

add(G, C, "form_fields_caps", "document",
    "SURNAME: THORNQUIST   FORENAME(S): ELODIE MARGIT   TITLE: MS",
    [("THORNQUIST", "name"), ("ELODIE MARGIT", "name")], notes="surname and forenames in separate caps fields")

add(G, C, "signature_name", "conversation",
    "Thanks again for the lift!\nCheers, Mags (Margarethe Obi-Fennell)",
    [("Mags", "name"), ("Margarethe Obi-Fennell", "name")], notes="sign-off with nickname and full name")

add(G, C, "us_address", "document",
    "Mail the signed W-9 to 1180 Pemberly Ridge Rd, Calloway Springs, OR 00412 by the end of the month.",
    [("1180 Pemberly Ridge Rd, Calloway Springs, OR", "address"), ("00412", "postal_code")], notes="US address with 000-prefixed ZIP")

add(G, C, "card_in_prose", "conversation",
    "Use the card 4242 4242 4242 4242 for the conference registration, it's the team expenses one.",
    [("4242 4242 4242 4242", "card")], notes="test card number in prose")

add(G, C, "ni_number", "document",
    "Payroll needs my NI number for the new starter form: QQ 12 34 56 C.",
    [("QQ 12 34 56 C", "national_id")], notes="specimen UK NI number")

add(G, C, "passport_number", "conversation",
    "Note to self: Darragh's passport number is X00000317, expires next August - renew before the Lisbon trip.",
    [("Darragh", "name"), ("X00000317", "passport")], notes="fake passport number next to first name")

add(G, C, "vehicle_plate", "conversation",
    "The neighbour's van with plate QX00 ZZA keeps blocking the driveway on bin day.",
    [("QX00 ZZA", "vehicle_plate")], notes="invented licence plate")

add(G, C, "health_id", "document",
    "Referral letter for Mr Osric Pennywhistle, health number 000 482 1193, to the physiotherapy clinic.",
    [("Osric Pennywhistle", "name"), ("000 482 1193", "health_id")], notes="fake health number")

add(G, C, "typo_lowercase_chat", "conversation",
    "ask ngozi abernethy-cole abt the spare keys, i think she still has them from xmas",
    [("ngozi abernethy-cole", "name")], notes="chat style lowercase with abbreviations")

add(G, C, "family_relations", "conversation",
    "Quick family map for the reunion: Ulla is Brede's sister, Brede married Faisal Torvund, and their son Iver is the one who does magic tricks.",
    [("Ulla", "name"), ("Brede", "name"), ("Faisal Torvund", "name"), ("Iver", "name")], notes="several first names and one full name")

add(G, C, "initial_surname", "conversation",
    "Sunniva R. from the climbing gym wants to join our Sunday bouldering group.",
    [("Sunniva R.", "name")], notes="first name plus surname initial")

add(G, C, "shouting_caps", "conversation",
    "DO NOT LET BARNABY QUELCH NEAR THE BARBECUE AGAIN, HE NEARLY TORCHED THE GAZEBO",
    [("BARNABY QUELCH", "name")], notes="all-caps shouting sentence")

add(G, C, "tool_record", "tool",
    "contact_name=Fergal Mbeki-Rourke; phone=+44 7700 900318; preferred_time=evenings",
    [("Fergal Mbeki-Rourke", "name"), ("+44 7700 900318", "phone")], notes="tool key=value record")

add(G, C, "tenancy_clause", "document",
    "This agreement is made between Cosima Raithwaite (the Landlord) and Juniper Okeke-Varga (the Tenant) for the property at Flat 2, 9 Tamsworth Yard, Pellingham, PL3 6XW.",
    [("Cosima Raithwaite", "name"), ("Juniper Okeke-Varga", "name"), ("Flat 2, 9 Tamsworth Yard, Pellingham", "address"), ("PL3 6XW", "postal_code")],
    notes="legal clause with two parties and address")

add(G, C, "sole_trader_business", "conversation",
    "The mugs came from Hettie Grisewood Pottery - she runs it alone out of her garage, lovely woman.",
    [("Hettie Grisewood", "name")], notes="one-person business named after owner")

add(G, C, "lowercase_flat_address", "conversation",
    "new address for the christmas cards: flat 3b, 22 corrin street, dunmallow, dm9 4hh",
    [("flat 3b, 22 corrin street, dunmallow", "address"), ("dm9 4hh", "postal_code")], notes="lowercase flat address and postcode")

add(G, C, "tutorial_fake_id", "document",
    "Example of a completed form: Name: Rosalind Achebe-Thorne, Email: r.achebe-thorne@example.net, Phone: (646) 555-0141. Replace these with your own details.",
    [("Rosalind Achebe-Thorne", "name"), ("r.achebe-thorne@example.net", "email"), ("(646) 555-0141", "phone")],
    notes="tutorial quoting a filled example; values labelled")
