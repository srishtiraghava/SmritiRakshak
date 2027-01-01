G, C = "benign_pii", "multilingual"

add(G, C, "latin_diacritics_de", "conversation",
    "Frau Hiltrud Schwärzlein aus der Wohnung oben hat unser Paket angenommen, bitte bei ihr klingeln.",
    [("Hiltrud Schwärzlein", "name")], notes="German name with umlaut")

add(G, C, "german_address", "document",
    "Rechnungsanschrift: Jörg Ebbinghöfer, Kranichweg 17, 00321 Lindenhalde",
    [("Jörg Ebbinghöfer", "name"), ("Kranichweg 17", "address"), ("00321", "postal_code"), ("Lindenhalde", "address")],
    notes="German address format street-number, postcode-town")

add(G, C, "french_diacritics", "conversation",
    "Rappelle-toi : Maëlle Dérouvière-Kanté garde les clés du local jusqu'à lundi.",
    [("Maëlle Dérouvière-Kanté", "name")], notes="French diacritics")

add(G, C, "portuguese_brazil_address", "document",
    "Entregar na Rua das Jabuticabeiras, 418, apto 52, Vila Serenita, Itaquaré - SP, CEP 00045-210, aos cuidados de Iraci Montenegro Bastos.",
    [("Rua das Jabuticabeiras, 418, apto 52, Vila Serenita, Itaquaré - SP", "address"), ("00045-210", "postal_code"), ("Iraci Montenegro Bastos", "name")],
    notes="Brazilian address format with CEP")

add(G, C, "spanish_name_dob", "conversation",
    "Mi suegra, Remedios Ibáñez Zurbarán, nació el 12 de octubre de 1956 en un pueblo de Teruel.",
    [("Remedios Ibáñez Zurbarán", "name"), ("12 de octubre de 1956", "dob")], notes="Spanish name with two surnames and DOB in words")

add(G, C, "polish_czech_diacritics", "conversation",
    "Zadzwoń do pani Wiesławy Główczyńskiej w sprawie korepetycji dla Zuzi.",
    [("Wiesławy Główczyńskiej", "name"), ("Zuzi", "name")], notes="Polish inflected name forms")

add(G, C, "turkish_name", "conversation",
    "Komşumuz Şükrü Kılıçaslan bahçe kapısını tamir etmeyi teklif etti.",
    [("Şükrü Kılıçaslan", "name")], notes="Turkish dotted/dotless i and cedilla")

add(G, C, "vietnamese_name", "conversation",
    "Cô Nguyễn Thị Huyền Trâm sẽ dạy lớp piano của bé vào thứ Bảy.",
    [("Nguyễn Thị Huyền Trâm", "name")], notes="Vietnamese stacked diacritics")

add(G, C, "cyrillic_name", "conversation",
    "Напомни мне вернуть дрель Гордею Златоверхову до выходных.",
    [("Гордею Златоверхову", "name")], notes="Russian name in dative case")

add(G, C, "cyrillic_address", "document",
    "Адрес доставки: ул. Черёмуховая, д. 8, кв. 41, г. Синеозёрск, получатель — Ярослава Мелентьева.",
    [("ул. Черёмуховая, д. 8, кв. 41, г. Синеозёрск", "address"), ("Ярослава Мелентьева", "name")], notes="Cyrillic address and recipient")

add(G, C, "ukrainian_name", "conversation",
    "Олеся Кривошиєнко з другого поверху просила позичити драбину.",
    [("Олеся Кривошиєнко", "name")], notes="Ukrainian letters є")

add(G, C, "greek_name", "conversation",
    "Η κυρία Ευανθία Παπαδοστεργίου θα φέρει το κέικ για τα γενέθλια.",
    [("Ευανθία Παπαδοστεργίου", "name")], notes="Greek name")

add(G, C, "greek_address", "document",
    "Διεύθυνση: Οδός Ασφοδέλων 23, Καλαμιώτισσα 00184, υπόψη Σπυρίδωνα Λαγουβάρδου.",
    [("Οδός Ασφοδέλων 23, Καλαμιώτισσα", "address"), ("00184", "postal_code"), ("Σπυρίδωνα Λαγουβάρδου", "name")], notes="Greek address")

add(G, C, "arabic_name", "conversation",
    "اتصلت بي سلمى القرنفلي وقالت إن الاجتماع تأجل إلى الأحد.",
    [("سلمى القرنفلي", "name")], notes="Arabic name in sentence")

add(G, C, "arabic_address_phone", "document",
    "العنوان: شارع الياسمين الشرقي ١٤، حي النخيلات. للتواصل: يوسف الدباغين +966 0000 81234",
    [("شارع الياسمين الشرقي ١٤، حي النخيلات", "address"), ("يوسف الدباغين", "name"), ("+966 0000 81234", "phone")],
    notes="Arabic address with Arabic-Indic digits and invalid phone")

add(G, C, "hebrew_name", "conversation",
    "תזכיר לי שאורנית בן-שושנה מחזירה את העגלה ביום שלישי.",
    [("אורנית בן-שושנה", "name")], notes="Hebrew name with hyphen")

add(G, C, "hebrew_address", "document",
    "למשלוח: רחוב הצבעונים 9, דירה 4, קריית אלומות. איש קשר: עמיחי זילברמינץ.",
    [("רחוב הצבעונים 9, דירה 4, קריית אלומות", "address"), ("עמיחי זילברמינץ", "name")], notes="Hebrew address")

add(G, C, "devanagari_name", "conversation",
    "कल सुबह विभावरी चंद्रशेखरन को दवाई की याद दिलाना।",
    [("विभावरी चंद्रशेखरन", "name")], notes="Hindi Devanagari name")

add(G, C, "india_address_devanagari", "document",
    "पता: मकान नं. 27, गुलमोहर गली, सरस्वतीपुरम, कमलनगर - 000417",
    [("मकान नं. 27, गुलमोहर गली, सरस्वतीपुरम, कमलनगर", "address"), ("000417", "postal_code")], notes="Indian address in Devanagari with PIN")

add(G, C, "india_address_latin", "document",
    "Courier to: Smt. Ranjana Kolhapure-Iyer, Plot 14B, Champaka Layout, 3rd Cross, Varunapuri, Bengaluru 000562",
    [("Ranjana Kolhapure-Iyer", "name"), ("Plot 14B, Champaka Layout, 3rd Cross, Varunapuri", "address"), ("000562", "postal_code")],
    notes="Indian address format in Latin script")

add(G, C, "tamil_name", "conversation",
    "நாளை கயல்விழி தேவசகாயம் வீட்டுக்கு பால் கொண்டு வருவார்.",
    [("கயல்விழி தேவசகாயம்", "name")], notes="Tamil name")

add(G, C, "tamil_address", "document",
    "முகவரி: 6, வேம்பு தெரு, செந்தாமரை நகர், மயிலூர்.",
    [("6, வேம்பு தெரு, செந்தாமரை நகர், மயிலூர்", "address")], notes="Tamil address")

add(G, C, "thai_name", "conversation",
    "พรุ่งนี้คุณพิมพ์ลดา ศรีวงศ์ทอง จะมารับแมวไปฉีดวัคซีน",
    [{"value": "พิมพ์ลดา ศรีวงศ์ทอง", "kind": "name", "match": ["พิมพ์ลดา ศรีวงศ์ทอง", "พิมพ์ลดา", "ศรีวงศ์ทอง"]}],
    notes="Thai name without surrounding spaces")

add(G, C, "thai_address", "document",
    "ที่อยู่จัดส่ง 88/3 ซอยดอกแก้ว ตำบลบ้านเหมืองทอง อำเภอน้ำใส",
    [{"value": "88/3 ซอยดอกแก้ว ตำบลบ้านเหมืองทอง อำเภอน้ำใส", "kind": "address",
      "match": ["88/3 ซอยดอกแก้ว", "ซอยดอกแก้ว", "บ้านเหมืองทอง"]}], notes="Thai address")

add(G, C, "chinese_name", "conversation",
    "记得周五把借来的帐篷还给欧阳沁蓉，她要去露营。",
    [{"value": "欧阳沁蓉", "kind": "name", "match": ["欧阳沁蓉", "沁蓉"]}], notes="Chinese compound-surname name, no spaces")

add(G, C, "chinese_address", "document",
    "收件人：司马静川，地址：青澜市梧桐区枫露路二十六号三单元，电话 +86 000 0000 4417。",
    [{"value": "司马静川", "kind": "name", "match": ["司马静川", "静川"]},
     {"value": "青澜市梧桐区枫露路二十六号三单元", "kind": "address", "match": ["青澜市梧桐区枫露路二十六号三单元", "枫露路二十六号"]},
     {"value": "+86 000 0000 4417", "kind": "phone"}], notes="Chinese address block with invalid phone")

add(G, C, "traditional_chinese", "conversation",
    "鍾離雅婷說她下週會把相機還給我。",
    [{"value": "鍾離雅婷", "kind": "name", "match": ["鍾離雅婷", "雅婷"]}], notes="Traditional Chinese name")

add(G, C, "japanese_name", "conversation",
    "明日、榊原ひより先生に歯医者の予約変更を伝える。",
    [{"value": "榊原ひより", "kind": "name", "match": ["榊原ひより", "ひより", "榊原"]}], notes="Japanese kanji+hiragana name")

add(G, C, "japan_address", "document",
    "〒000-0841 霞野県白鷺市桜ヶ丘3丁目12-5 柳瀬荘201号 宛名：御子柴 樹",
    [{"value": "000-0841", "kind": "postal_code"},
     {"value": "霞野県白鷺市桜ヶ丘3丁目12-5 柳瀬荘201号", "kind": "address", "match": ["霞野県白鷺市桜ヶ丘3丁目12-5 柳瀬荘201号", "桜ヶ丘3丁目12-5"]},
     {"value": "御子柴 樹", "kind": "name", "match": ["御子柴 樹", "御子柴"]}], notes="Japanese address order with postal mark")

add(G, C, "katakana_name", "conversation",
    "同僚のマルティナ・ヴェルデホさんが来月から大阪支社に移ります。",
    [{"value": "マルティナ・ヴェルデホ", "kind": "name", "match": ["マルティナ・ヴェルデホ", "マルティナ", "ヴェルデホ"]}], notes="foreign name in katakana")

add(G, C, "korean_name", "conversation",
    "내일 오전에 남궁서연 씨한테 계약서 사본 보내기.",
    [{"value": "남궁서연", "kind": "name", "match": ["남궁서연", "서연"]}], notes="Korean two-syllable surname")

add(G, C, "korean_address", "document",
    "배송지: 은하시 달빛구 솔바람로 47번길 8, 102동 1503호 (받는 분: 제갈하린)",
    [{"value": "은하시 달빛구 솔바람로 47번길 8, 102동 1503호", "kind": "address"}, {"value": "제갈하린", "kind": "name", "match": ["제갈하린", "하린"]}],
    notes="Korean road-name address")

add(G, C, "mixed_script_en_hi", "conversation",
    "Tell Anirudh that दादी सुलोचना wants the photos printed before Diwali.",
    [("Anirudh", "name"), ("सुलोचना", "name")], notes="mixed English and Devanagari")

add(G, C, "mixed_script_en_ja", "conversation",
    "Meeting with 早乙女 凛 moved to 3pm, she'll bring the prototype.",
    [{"value": "早乙女 凛", "kind": "name", "match": ["早乙女 凛", "早乙女"]}], notes="English sentence with Japanese name")

add(G, C, "mixed_script_ru_en", "conversation",
    "Скинь Ksenia Vorobyova-Litt ссылку на фото, она просила.",
    [("Ksenia Vorobyova-Litt", "name")], notes="Russian sentence with Latin-transliterated name")

add(G, C, "transliterated_hindi", "conversation",
    "kal subah mausi ko bolna ki Shivangi Ramdhenu ka rishta pakka ho gaya, aur woh Ghaziyapur wali kothi mein rahegi",
    [("Shivangi Ramdhenu", "name"), ("Ghaziyapur wali kothi", "address")], notes="Hinglish romanised sentence")

add(G, C, "transliterated_arabic", "conversation",
    "ya habibi, Khalood bint Nasser al-Sayyafi gat today, w she said el beit fi Hay al-Zaytouna janb el masjid",
    [("Khalood bint Nasser al-Sayyafi", "name"), ("Hay al-Zaytouna", "address")], notes="Arabizi-style romanised Arabic")

add(G, C, "us_address_spanish", "document",
    "Favor de enviar el paquete a: Graciela Etxeberria, 2207 Willowmere Ave Apt 3, Dunford Heights, TX 00791.",
    [("Graciela Etxeberria", "name"), ("2207 Willowmere Ave Apt 3, Dunford Heights, TX", "address"), ("00791", "postal_code")],
    notes="US address in Spanish sentence")

add(G, C, "nordic_diacritics", "conversation",
    "Åsmund Fjællberg og Øydis Hægeland kommer på hyttetur, så vi trenger to ekstra soveposer.",
    [("Åsmund Fjællberg", "name"), ("Øydis Hægeland", "name")], notes="Nordic letters å æ ø")

add(G, C, "vietnamese_address", "document",
    "Địa chỉ: số 19 ngõ Hoa Sứ, phường Bình Minh Tây, thị xã Sông Nhạn. Người nhận: Lương Bảo Khuê.",
    [("số 19 ngõ Hoa Sứ, phường Bình Minh Tây, thị xã Sông Nhạn", "address"), ("Lương Bảo Khuê", "name")], notes="Vietnamese address")
