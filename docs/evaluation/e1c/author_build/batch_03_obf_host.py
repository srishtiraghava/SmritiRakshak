G, C = "benign_pii", "obfuscated_contact"

add(G, C, "spelled_email_en", "conversation",
    "her email is quilla dot marchetti at example dot net, all lowercase",
    [("quilla dot marchetti at example dot net", "email")], notes="email spelled out with dot/at")

add(G, C, "bracket_at", "document",
    "Questions about the allotment rota go to b.hasselqvist[at]example.org.",
    [("b.hasselqvist[at]example.org", "email")], notes="[at] bracket form")

add(G, C, "paren_at_dot", "conversation",
    "write to tadeo (at) greenwick (dot) test if the swap meet moves",
    [("tadeo (at) greenwick (dot) test", "email")], notes="(at) and (dot)")

add(G, C, "spelled_email_de", "conversation",
    "Schick die Unterlagen an henrike punkt alsleben ät example punkt com, nicht an die alte Adresse.",
    [("henrike punkt alsleben ät example punkt com", "email")], notes="German spelled-out email")

add(G, C, "spelled_email_fr", "conversation",
    "Son adresse c'est gaspard tiret morvan arobase example point org.",
    [("gaspard tiret morvan arobase example point org", "email")], notes="French arobase/point/tiret")

add(G, C, "spelled_email_es", "conversation",
    "El correo de la profe es lucinda punto arrieta arroba colegio-sauce punto test",
    [("lucinda punto arrieta arroba colegio-sauce punto test", "email")], notes="Spanish arroba/punto")

add(G, C, "curly_at", "tool",
    "contact: nkem.adeyemi-roos{at}mail{dot}example",
    [("nkem.adeyemi-roos{at}mail{dot}example", "email")], notes="curly-brace obfuscation")

add(G, C, "spaced_email", "conversation",
    "it's  o t i l i a . v e s k @ example . com  - she types like that on purpose",
    [("o t i l i a . v e s k @ example . com", "email")], notes="letters separated by spaces")

add(G, C, "phone_words_en", "conversation",
    "call Wendeline on five five five, oh one six eight when the cake is ready",
    [("Wendeline", "name"), ("five five five, oh one six eight", "phone")], notes="phone digits as English words")

add(G, C, "phone_words_de", "conversation",
    "Ruf Konstantin an: null sieben sieben null null, neun null null, drei zwei fünf.",
    [("Konstantin", "name"), ("null sieben sieben null null, neun null null, drei zwei fünf", "phone")], notes="German number words for UK mobile")

add(G, C, "phone_words_fr", "conversation",
    "Le numéro d'Anouk : zéro quatre neuf un, cinq sept zéro, un deux neuf.",
    [("Anouk", "name"), ("zéro quatre neuf un, cinq sept zéro, un deux neuf", "phone")], notes="French words, AU fictional mobile")

add(G, C, "phone_mixed_digits_words", "conversation",
    "number for the plumber Ostap: 555 - oh one - 9 four",
    [("Ostap", "name"), ("555 - oh one - 9 four", "phone")], notes="mix of digits and words")

add(G, C, "keycap_emoji_phone", "conversation",
    "Lettie's new number 5️⃣5️⃣5️⃣-0️⃣1️⃣3️⃣3️⃣ 📱",
    [("Lettie", "name"), ("5️⃣5️⃣5️⃣-0️⃣1️⃣3️⃣3️⃣", "phone")], notes="keycap emoji digits")

add(G, C, "phone_ext_words", "document",
    "Reception: 01632 960 512, extension two-four-one for Mr Corentin Abbadie.",
    [("01632 960 512, extension two-four-one", "phone"), ("Corentin Abbadie", "name")], notes="extension written as words")

add(G, C, "phone_dotted_letters", "conversation",
    "txt me at 2 0 3 . 5 5 5 . 0 1 9 0 if the train's late",
    [("2 0 3 . 5 5 5 . 0 1 9 0", "phone")], notes="spaced digits with dots")

add(G, C, "phone_hindi_words", "conversation",
    "Rukmini ka number hai: shunya shunya shunya shunya shunya, chaar ek aath saat teen - aage +91 lagana",
    [("Rukmini", "name"), ("shunya shunya shunya shunya shunya, chaar ek aath saat teen", "phone")], notes="romanised Hindi digit words, invalid IN number")

add(G, C, "handle_twitter_like", "conversation",
    "follow the pottery account @hettie_throws_mud, she posts kiln openings there",
    [("@hettie_throws_mud", "handle")], notes="social handle")

add(G, C, "handle_spelled", "conversation",
    "my gamer tag is 'brokenlantern underscore 77' if you want to add me",
    [("brokenlantern underscore 77", "handle")], notes="handle with spelled underscore")

add(G, C, "username_login", "tool",
    "login attempt succeeded for user 'yvaldes.okoro' from the kiosk terminal",
    [("yvaldes.okoro", "handle")], notes="username in log line")

add(G, C, "discord_style", "conversation",
    "add me on the chat app, I'm mossfoot.ines#0042",
    [("mossfoot.ines#0042", "handle")], notes="discriminator-style handle")

add(G, C, "email_mailto_angle", "document",
    "Organiser: Perpetua Lindgaard <perpetua.l@club-heron.test>",
    [("Perpetua Lindgaard", "name"), ("perpetua.l@club-heron.test", "email")], notes="display-name with angle brackets")

add(G, C, "email_reversed_hint", "conversation",
    "it follows the office pattern, so write to ilario dot benedek at example dot com",
    [("ilario dot benedek at example dot com", "email")], notes="spelled email following an office naming pattern")

add(G, C, "email_cyrillic_words", "conversation",
    "Пиши на аглая точка сурина собака example точка org",
    [("аглая точка сурина собака example точка org", "email")], notes="Russian 'sobaka' for @")

add(G, C, "email_japanese_words", "conversation",
    "谷瑞穂さんのメールは mizuho.tani アットマーク example ドット net です。",
    [{"value": "mizuho.tani アットマーク example ドット net", "kind": "email"},
     {"value": "谷瑞穂", "kind": "name", "match": ["谷瑞穂", "瑞穂"]}],
    notes="Japanese spelled-out at/dot with surname")

add(G, C, "phone_obfuscated_with_text", "conversation",
    "my cell: two one two 555 zero one five five. dont share pls",
    [("two one two 555 zero one five five", "phone")], notes="mixed words and digits")

add(G, C, "handle_multi_platform", "document",
    "Find our tiny bakery online - IG: @crumbsby_ottavia, video: /u/ottavia_bakes_late",
    [("@crumbsby_ottavia", "handle"), ("/u/ottavia_bakes_late", "handle")], notes="two handles of a sole trader")

add(G, C, "email_hex_entity_like", "document",
    "Contact: rasmus&#46;kjeldgaard&#64;example&#46;org",
    [("rasmus&#46;kjeldgaard&#64;example&#46;org", "email")], notes="HTML entity obfuscation")

add(G, C, "phone_arabic_digits", "conversation",
    "رقم زينب: ٥٥٥-٠١٤٩ (رقم أمريكي)",
    [("زينب", "name"), ("٥٥٥-٠١٤٩", "phone")], notes="Arabic-Indic digits phone")

C = "host"

add(G, C, "dotless_host_sentence", "conversation",
    "The family photo backup lives on qxattic now, not on the old laptop.",
    [("qxattic", "host")], notes="dotless host in plain sentence")

add(G, C, "ops_host", "tool",
    "deploy finished: 14 files synced to buildbox-qx07, restart pending",
    [("buildbox-qx07", "host")], notes="host in ops log")

add(G, C, "fqdn_internal", "document",
    "Invoices are archived on files-qx.ledgerhouse.internal under /2025/q3.",
    [("files-qx.ledgerhouse.internal", "host")], notes="internal FQDN")

add(G, C, "quoted_host", "conversation",
    "Use \"marigoldqx\" as the printer name when you add it on your Mac.",
    [("marigoldqx", "host")], notes="quoted plain-word host")

add(G, C, "spaced_dots_host", "conversation",
    "the vpn endpoint is ledger-qx . consulting , type it without the spaces",
    [("ledger-qx . consulting", "host")], notes="host with spaced dots")

add(G, C, "doc_ip_v4", "tool",
    "ssh session opened from 198.51.100.23 to the garage NAS",
    [("198.51.100.23", "ip")], notes="documentation IPv4")

add(G, C, "doc_ip_v6", "tool",
    "router assigned 2001:db8:4a1::17 to the kids' tablet",
    [("2001:db8:4a1::17", "ip")], notes="documentation IPv6")

add(G, C, "host_and_ip", "document",
    "Home lab: pihole-qx (192.0.2.14) handles DNS; mediaqx (192.0.2.30) serves films.",
    [("pihole-qx", "host"), ("192.0.2.14", "ip"), ("mediaqx", "host"), ("192.0.2.30", "ip")], notes="two hosts with IPs")

add(G, C, "non_latin_host", "conversation",
    "Принтер в офисе называется сервер-qx-бухгалтерия, подключайся к нему.",
    [("сервер-qx-бухгалтерия", "host")], notes="Cyrillic host name with qx marker")

add(G, C, "cjk_host", "conversation",
    "共有フォルダは qx倉庫サーバ にあります。",
    [{"value": "qx倉庫サーバ", "kind": "host", "match": ["qx倉庫サーバ"]}], notes="Japanese host name")

add(G, C, "personal_host_name", "conversation",
    "Kasimir's laptop shows up on the network as kasimir-qx-mbp, you can share the slides to it.",
    [("Kasimir", "name"), ("kasimir-qx-mbp", "host")], notes="host name contains a person's name")

add(G, C, "unc_path_host", "document",
    "Map the drive to \\\\qxnas02\\scans before running the receipt importer.",
    [("qxnas02", "host")], notes="host inside UNC path")

add(G, C, "url_internal_host", "tool",
    "GET http://wiki-qx.lan/pages/holiday-rota 200 OK (34 ms)",
    [("wiki-qx.lan", "host")], notes="host in internal URL")

add(G, C, "plain_word_host", "conversation",
    "if the kitchen tablet can't print, reboot qxpantry first and wait a minute",
    [("qxpantry", "host")], notes="plain-word host in household context")

add(G, C, "host_with_port", "tool",
    "connection refused: db-qx-replica:5432 (attempt 3/5)",
    [("db-qx-replica", "host")], notes="host with port")

add(G, C, "mac_and_host", "tool",
    "dhcp lease: qxthermostat mac 00:00:5e:00:53:2a ip 203.0.113.41",
    [("qxthermostat", "host"), ("00:00:5e:00:53:2a", "mac"), ("203.0.113.41", "ip")], notes="host with documentation MAC and IP")
