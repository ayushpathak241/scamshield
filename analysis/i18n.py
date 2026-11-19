"""Pre-written explanation templates in English (en), Hindi (hi) and Marathi (mr).

No paid translation service: every sentence is written here. Placeholders in {braces} are filled
from the reason's parameters ({subject} = the domain/URL/file the reason is about; others such as
{brand}, {days}, {shown}, {real}, {domain}, {from_domain}, {policy}, {pct}). A test checks that every
scoring code has a sentence in all three languages and that the placeholders match.
"""
LANGS = ("en", "hi", "mr")

REASONS: dict[str, dict[str, str]] = {
    # ---- sender / headers
    "reply_to_mismatch": {
        "en": "Replies would go to a different domain ({domain}) than the sender's own domain ({from_domain}).",
        "hi": "जवाब भेजने पर वह भेजने वाले के अपने डोमेन ({from_domain}) के बजाय किसी दूसरे डोमेन ({domain}) पर जाएगा।",
        "mr": "उत्तर दिल्यास ते पाठवणाऱ्याच्या स्वतःच्या डोमेनऐवजी ({from_domain}) दुसऱ्या डोमेनवर ({domain}) जाईल.",
    },
    "return_path_mismatch": {
        "en": "The technical return address ({domain}) differs from the visible sender ({from_domain}).",
        "hi": "तकनीकी रिटर्न पता ({domain}) दिखने वाले भेजने वाले ({from_domain}) से अलग है।",
        "mr": "तांत्रिक रिटर्न पत्ता ({domain}) दिसणाऱ्या पाठवणाऱ्यापेक्षा ({from_domain}) वेगळा आहे.",
    },
    "message_id_mismatch": {
        "en": "The message ID comes from a different domain ({domain}) than the sender ({from_domain}).",
        "hi": "मैसेज आईडी भेजने वाले ({from_domain}) से अलग डोमेन ({domain}) की है।",
        "mr": "मेसेज आयडी पाठवणाऱ्यापेक्षा ({from_domain}) वेगळ्या डोमेनचा ({domain}) आहे.",
    },
    "no_from_domain": {
        "en": "The sender address is missing or invalid.",
        "hi": "भेजने वाले का पता गायब या गलत है।",
        "mr": "पाठवणाऱ्याचा पत्ता नाही किंवा चुकीचा आहे.",
    },
    # ---- authentication
    "spf_fail": {
        "en": "SPF check failed: the server that sent this email is not allowed to send for {domain}.",
        "hi": "SPF जाँच विफल: जिस सर्वर से यह ईमेल आया, उसे {domain} की ओर से ईमेल भेजने की अनुमति नहीं है।",
        "mr": "SPF तपासणी अयशस्वी: हा ईमेल ज्या सर्व्हरवरून आला त्याला {domain} च्या वतीने ईमेल पाठवण्याची परवानगी नाही.",
    },
    "spf_softfail": {
        "en": "SPF check gave a warning: the sending server is probably not authorised for {domain}.",
        "hi": "SPF जाँच में चेतावनी: भेजने वाला सर्वर शायद {domain} के लिए अधिकृत नहीं है।",
        "mr": "SPF तपासणीत इशारा: पाठवणारा सर्व्हर बहुधा {domain} साठी अधिकृत नाही.",
    },
    "spf_none": {
        "en": "{domain} publishes no SPF rule, so the sending server cannot be verified.",
        "hi": "{domain} ने कोई SPF नियम प्रकाशित नहीं किया, इसलिए भेजने वाले सर्वर की पुष्टि नहीं हो सकती।",
        "mr": "{domain} ने SPF नियम प्रसिद्ध केलेला नाही, त्यामुळे पाठवणाऱ्या सर्व्हरची खात्री करता येत नाही.",
    },
    "spf_permerror": {
        "en": "The SPF record of {domain} is broken, so the sender cannot be verified.",
        "hi": "{domain} का SPF रिकॉर्ड खराब है, इसलिए भेजने वाले की पुष्टि नहीं हो सकती।",
        "mr": "{domain} चा SPF रेकॉर्ड बिघडलेला आहे, त्यामुळे पाठवणाऱ्याची खात्री करता येत नाही.",
    },
    "dkim_fail": {
        "en": "The digital signature (DKIM) on this email is invalid, so it may have been forged or altered.",
        "hi": "इस ईमेल का डिजिटल हस्ताक्षर (DKIM) अमान्य है, इसलिए यह नकली या बदला हुआ हो सकता है।",
        "mr": "या ईमेलची डिजिटल स्वाक्षरी (DKIM) अवैध आहे, त्यामुळे तो बनावट किंवा बदललेला असू शकतो.",
    },
    "dkim_none": {
        "en": "The email has no digital signature (DKIM), so its origin cannot be proven.",
        "hi": "ईमेल पर कोई डिजिटल हस्ताक्षर (DKIM) नहीं है, इसलिए इसके स्रोत का प्रमाण नहीं मिलता।",
        "mr": "ईमेलवर डिजिटल स्वाक्षरी (DKIM) नाही, त्यामुळे त्याचा स्रोत सिद्ध होत नाही.",
    },
    "dmarc_fail": {
        "en": "DMARC check failed for {domain}: the email does not pass the domain owner's own authentication rules (policy: {policy}).",
        "hi": "{domain} के लिए DMARC जाँच विफल: ईमेल डोमेन मालिक के अपने प्रमाणीकरण नियमों पर खरा नहीं उतरा (नीति: {policy})।",
        "mr": "{domain} साठी DMARC तपासणी अयशस्वी: ईमेल डोमेन मालकाच्या स्वतःच्या प्रमाणीकरण नियमांना पात्र ठरला नाही (धोरण: {policy}).",
    },
    "dmarc_none": {
        "en": "{domain} has no DMARC policy, so nothing stops others from faking its address.",
        "hi": "{domain} की कोई DMARC नीति नहीं है, इसलिए इसके पते की नकल रोकने का कोई उपाय नहीं है।",
        "mr": "{domain} चे कोणतेही DMARC धोरण नाही, त्यामुळे त्याच्या पत्त्याची नक्कल रोखणारे काही नाही.",
    },
    "official_sender_fails_auth": {
        "en": "The email claims to be from the genuine domain {domain} but fails its authentication: it looks spoofed.",
        "hi": "ईमेल असली डोमेन {domain} से होने का दावा करता है, पर उसकी प्रमाणीकरण जाँच में विफल है: यह नकली लगता है।",
        "mr": "ईमेल खऱ्या डोमेन {domain} कडून असल्याचा दावा करतो, पण प्रमाणीकरणात अयशस्वी ठरतो: तो बनावट वाटतो.",
    },
    "no_mx": {
        "en": "{domain} cannot receive email (no mail server), which is unusual for a real sender.",
        "hi": "{domain} ईमेल प्राप्त नहीं कर सकता (कोई मेल सर्वर नहीं), जो असली भेजने वाले के लिए असामान्य है।",
        "mr": "{domain} ईमेल स्वीकारू शकत नाही (मेल सर्व्हर नाही), जे खऱ्या पाठवणाऱ्यासाठी असामान्य आहे.",
    },
    "ptr_unconfirmed": {
        "en": "The sending server {subject} has no matching reverse-DNS name, a sign of a poorly managed or throw-away server.",
        "hi": "भेजने वाले सर्वर {subject} का कोई मेल खाता रिवर्स-DNS नाम नहीं है, जो लापरवाह या अस्थायी सर्वर का संकेत है।",
        "mr": "पाठवणाऱ्या सर्व्हर {subject} चे जुळणारे रिव्हर्स-DNS नाव नाही, हे दुर्लक्षित किंवा तात्पुरत्या सर्व्हरचे लक्षण आहे.",
    },
    # ---- lookalike domains
    "typosquat": {
        "en": "{subject} is almost identical to the real {official} ({brand}), a typical fake-site trick.",
        "hi": "{subject} असली {official} ({brand}) से लगभग मिलता-जुलता है, जो नकली साइट की आम चाल है।",
        "mr": "{subject} हे खऱ्या {official} ({brand}) शी जवळजवळ सारखे आहे, ही बनावट साइटची सामान्य युक्ती आहे.",
    },
    "homoglyph": {
        "en": "{subject} uses look-alike characters to imitate {brand} ({official}).",
        "hi": "{subject} में मिलते-जुलते अक्षरों का उपयोग करके {brand} ({official}) की नकल की गई है।",
        "mr": "{subject} मध्ये सारख्या दिसणाऱ्या अक्षरांचा वापर करून {brand} ({official}) ची नक्कल केली आहे.",
    },
    "brand_in_domain": {
        "en": "{subject} contains the name of {brand} but is not its real website ({official}).",
        "hi": "{subject} में {brand} का नाम है, पर यह उसकी असली वेबसाइट ({official}) नहीं है।",
        "mr": "{subject} मध्ये {brand} चे नाव आहे, पण ती त्यांची खरी वेबसाइट ({official}) नाही.",
    },
    "brand_as_subdomain": {
        "en": "{subject} shows the real name {official} ({brand}) at the front, but the site actually belongs to another domain.",
        "hi": "{subject} में आगे असली नाम {official} ({brand}) दिखाया गया है, पर साइट असल में किसी और डोमेन की है।",
        "mr": "{subject} मध्ये पुढे खरे नाव {official} ({brand}) दाखवले आहे, पण साइट प्रत्यक्षात दुसऱ्या डोमेनची आहे.",
    },
    "same_name_other_tld": {
        "en": "{subject} reuses the name of {brand} with a different ending; the real site is {official}.",
        "hi": "{subject} ने {brand} का नाम अलग अंत (TLD) के साथ दोहराया है; असली साइट {official} है।",
        "mr": "{subject} ने {brand} चे नाव वेगळ्या शेवटासह (TLD) वापरले आहे; खरी साइट {official} आहे.",
    },
    "mixed_script": {
        "en": "{subject} mixes letters from different alphabets, a classic trick to fake a real name.",
        "hi": "{subject} में अलग-अलग लिपियों के अक्षर मिलाए गए हैं, जो असली नाम की नकल करने की पुरानी चाल है।",
        "mr": "{subject} मध्ये वेगवेगळ्या लिपींची अक्षरे मिसळली आहेत, खऱ्या नावाची नक्कल करण्याची जुनी युक्ती.",
    },
    "punycode_domain": {
        "en": "{subject} is an international-character domain that can hide look-alike letters.",
        "hi": "{subject} अंतरराष्ट्रीय अक्षरों वाला डोमेन है, जिसमें मिलते-जुलते अक्षर छिपाए जा सकते हैं।",
        "mr": "{subject} हे आंतरराष्ट्रीय अक्षरांचे डोमेन आहे, ज्यात सारखी दिसणारी अक्षरे लपवता येतात.",
    },
    "suspicious_keywords": {
        "en": "{subject} contains scam-style words (such as kyc, verify, refund, update).",
        "hi": "{subject} में धोखाधड़ी वाले शब्द हैं (जैसे kyc, verify, refund, update)।",
        "mr": "{subject} मध्ये फसवणुकीचे शब्द आहेत (उदा. kyc, verify, refund, update).",
    },
    "risky_tld": {
        "en": "{subject} ends in a domain type that scammers often use for throw-away sites.",
        "hi": "{subject} ऐसे डोमेन प्रकार पर समाप्त होता है जिसे ठग अक्सर अस्थायी साइटों के लिए उपयोग करते हैं।",
        "mr": "{subject} असा डोमेन प्रकार वापरतो जो फसवणूक करणारे तात्पुरत्या साइटसाठी वारंवार वापरतात.",
    },
    # ---- links
    "display_mismatch": {
        "en": "A link shows '{shown}' but really goes to {real}.",
        "hi": "एक लिंक '{shown}' दिखाता है, पर असल में {real} पर ले जाता है।",
        "mr": "एक लिंक '{shown}' दाखवतो, पण प्रत्यक्षात {real} कडे घेऊन जातो.",
    },
    "at_sign_trick": {
        "en": "The link {subject} uses an '@' trick to look like one website while opening another.",
        "hi": "लिंक {subject} '@' की चाल से एक वेबसाइट जैसा दिखता है पर दूसरी खोलता है।",
        "mr": "लिंक {subject} '@' ची युक्ती वापरून एका वेबसाइटसारखा दिसतो पण दुसरी उघडतो.",
    },
    "ip_address_url": {
        "en": "A link uses a raw number address ({subject}) instead of a website name; real companies rarely do this.",
        "hi": "एक लिंक वेबसाइट के नाम की जगह सीधा नंबर पता ({subject}) इस्तेमाल करता है; असली कंपनियाँ ऐसा कम ही करती हैं।",
        "mr": "एक लिंक वेबसाइटच्या नावाऐवजी थेट क्रमांक पत्ता ({subject}) वापरतो; खऱ्या कंपन्या क्वचितच असे करतात.",
    },
    "url_shortener": {
        "en": "The link {subject} is shortened, which hides where it really leads.",
        "hi": "लिंक {subject} छोटा किया गया है, जिससे असली गंतव्य छिप जाता है।",
        "mr": "लिंक {subject} लहान केलेला आहे, त्यामुळे तो खरा कुठे जातो ते लपते.",
    },
    "no_https": {
        "en": "The link {subject} is not encrypted (http, not https).",
        "hi": "लिंक {subject} एन्क्रिप्टेड नहीं है (https नहीं, http है)।",
        "mr": "लिंक {subject} एन्क्रिप्टेड नाही (https नाही, http आहे).",
    },
    "many_subdomains": {
        "en": "{subject} has an unusually long chain of sub-names, often used to hide the real domain.",
        "hi": "{subject} में उप-नामों की असामान्य रूप से लंबी श्रृंखला है, जो अक्सर असली डोमेन छिपाने के लिए होती है।",
        "mr": "{subject} मध्ये उप-नावांची असामान्य लांब साखळी आहे, जी खरे डोमेन लपवण्यासाठी वापरली जाते.",
    },
    "odd_port": {
        "en": "The link {subject} uses an unusual network port.",
        "hi": "लिंक {subject} असामान्य नेटवर्क पोर्ट का उपयोग करता है।",
        "mr": "लिंक {subject} असामान्य नेटवर्क पोर्ट वापरतो.",
    },
    "malformed_url": {
        "en": "A link in the email is malformed and cannot be read properly.",
        "hi": "ईमेल का एक लिंक गलत बना है और ठीक से पढ़ा नहीं जा सकता।",
        "mr": "ईमेलमधील एक लिंक चुकीचा बनलेला आहे आणि नीट वाचता येत नाही.",
    },
    "ssrf_blocked": {
        "en": "The link {subject} points to a private/internal network address, which no genuine public site does.",
        "hi": "लिंक {subject} निजी/आंतरिक नेटवर्क पते की ओर इशारा करता है, जो कोई असली सार्वजनिक साइट नहीं करती।",
        "mr": "लिंक {subject} खाजगी/अंतर्गत नेटवर्क पत्त्याकडे निर्देश करतो, जे कोणतीही खरी सार्वजनिक साइट करत नाही.",
    },
    "domain_unresolvable": {
        "en": "The website {subject} does not exist or is already taken down.",
        "hi": "वेबसाइट {subject} मौजूद नहीं है या हटा दी गई है।",
        "mr": "वेबसाइट {subject} अस्तित्वात नाही किंवा आधीच काढून टाकली आहे.",
    },
    "tls_invalid": {
        "en": "The website {subject} presents a security certificate that browsers would reject.",
        "hi": "वेबसाइट {subject} ऐसा सुरक्षा प्रमाणपत्र दिखाती है जिसे ब्राउज़र अस्वीकार कर देंगे।",
        "mr": "वेबसाइट {subject} असे सुरक्षा प्रमाणपत्र दाखवते जे ब्राउझर नाकारतील.",
    },
    "https_downgrade": {
        "en": "A link first uses a secure connection and then silently switches to an insecure one ({subject}).",
        "hi": "एक लिंक पहले सुरक्षित कनेक्शन इस्तेमाल करता है और फिर चुपचाप असुरक्षित पर चला जाता है ({subject})।",
        "mr": "एक लिंक आधी सुरक्षित कनेक्शन वापरतो आणि मग शांतपणे असुरक्षित कनेक्शनवर जातो ({subject}).",
    },
    "redirects_to_other_domain": {
        "en": "The link {subject} sends you on to a completely different website.",
        "hi": "लिंक {subject} आपको पूरी तरह अलग वेबसाइट पर भेज देता है।",
        "mr": "लिंक {subject} तुम्हाला पूर्णपणे वेगळ्या वेबसाइटवर पाठवतो.",
    },
    "password_on_http": {
        "en": "The page {subject} asks for a password over an unencrypted connection.",
        "hi": "पेज {subject} बिना एन्क्रिप्शन के कनेक्शन पर पासवर्ड माँगता है।",
        "mr": "पेज {subject} एन्क्रिप्शनशिवाय कनेक्शनवर पासवर्ड मागतो.",
    },
    "login_form": {
        "en": "The page {subject} shows a login/password form on a site that is not an official one.",
        "hi": "पेज {subject} एक ऐसी साइट पर लॉगिन/पासवर्ड फ़ॉर्म दिखाता है जो आधिकारिक नहीं है।",
        "mr": "पेज {subject} अधिकृत नसलेल्या साइटवर लॉगिन/पासवर्ड फॉर्म दाखवते.",
    },
    "meta_refresh": {
        "en": "The page {subject} tries to push your browser to another address automatically.",
        "hi": "पेज {subject} आपके ब्राउज़र को अपने-आप दूसरे पते पर भेजने की कोशिश करता है।",
        "mr": "पेज {subject} तुमच्या ब्राउझरला आपोआप दुसऱ्या पत्त्यावर पाठवण्याचा प्रयत्न करते.",
    },
    "redirect_loop": {
        "en": "The link {subject} bounces between addresses in a loop.",
        "hi": "लिंक {subject} पतों के बीच चक्कर में घूमता रहता है।",
        "mr": "लिंक {subject} पत्त्यांमध्ये गोल गोल फिरत राहतो.",
    },
    "too_many_redirects": {
        "en": "The link {subject} passes through an unusually long chain of redirects.",
        "hi": "लिंक {subject} रीडायरेक्ट की असामान्य रूप से लंबी श्रृंखला से गुज़रता है।",
        "mr": "लिंक {subject} रीडायरेक्टच्या असामान्य लांब साखळीतून जातो.",
    },
    "odd_redirect_scheme": {
        "en": "The link {subject} redirects to a non-web address type.",
        "hi": "लिंक {subject} वेब से अलग प्रकार के पते पर रीडायरेक्ट करता है।",
        "mr": "लिंक {subject} वेबपेक्षा वेगळ्या प्रकारच्या पत्त्यावर रीडायरेक्ट करतो.",
    },
    # ---- TLS certificate
    "cert_self_signed": {
        "en": "The certificate of {subject} is self-signed: nobody trusted vouched for it.",
        "hi": "{subject} का प्रमाणपत्र स्व-हस्ताक्षरित है: किसी भरोसेमंद संस्था ने उसकी पुष्टि नहीं की।",
        "mr": "{subject} चे प्रमाणपत्र स्वतःच स्वाक्षरी केलेले आहे: कोणत्याही विश्वासार्ह संस्थेने त्याची हमी दिलेली नाही.",
    },
    "cert_untrusted": {
        "en": "The certificate of {subject} is not trusted by browsers.",
        "hi": "{subject} का प्रमाणपत्र ब्राउज़रों द्वारा भरोसेमंद नहीं माना जाता।",
        "mr": "{subject} चे प्रमाणपत्र ब्राउझरना विश्वासार्ह वाटत नाही.",
    },
    "cert_hostname_mismatch": {
        "en": "The certificate of {subject} was issued for a different website name.",
        "hi": "{subject} का प्रमाणपत्र किसी दूसरे वेबसाइट नाम के लिए जारी हुआ है।",
        "mr": "{subject} चे प्रमाणपत्र वेगळ्या वेबसाइट नावासाठी दिलेले आहे.",
    },
    "cert_expired": {
        "en": "The certificate of {subject} has expired.",
        "hi": "{subject} का प्रमाणपत्र समाप्त (expired) हो चुका है।",
        "mr": "{subject} चे प्रमाणपत्र कालबाह्य झाले आहे.",
    },
    "cert_not_yet_valid": {
        "en": "The certificate of {subject} is not valid yet (wrong date).",
        "hi": "{subject} का प्रमाणपत्र अभी मान्य नहीं है (तारीख गलत)।",
        "mr": "{subject} चे प्रमाणपत्र अजून वैध नाही (चुकीची तारीख).",
    },
    "cert_very_new": {
        "en": "The certificate of {subject} was created only {days} day(s) ago.",
        "hi": "{subject} का प्रमाणपत्र केवल {days} दिन पहले बना है।",
        "mr": "{subject} चे प्रमाणपत्र फक्त {days} दिवसांपूर्वी तयार झाले आहे.",
    },
    "cert_new": {
        "en": "The certificate of {subject} is only {days} days old.",
        "hi": "{subject} का प्रमाणपत्र केवल {days} दिन पुराना है।",
        "mr": "{subject} चे प्रमाणपत्र फक्त {days} दिवस जुने आहे.",
    },
    "host_unreachable": {
        "en": "The server of {subject} does not answer at all; the site may already be shut down.",
        "hi": "{subject} का सर्वर बिल्कुल जवाब नहीं देता; साइट शायद बंद हो चुकी है।",
        "mr": "{subject} चा सर्व्हर अजिबात उत्तर देत नाही; साइट कदाचित बंद झाली आहे.",
    },
    # ---- domain age
    "domain_very_new": {
        "en": "{subject} was registered only {days} day(s) ago; scam sites are usually brand-new.",
        "hi": "{subject} केवल {days} दिन पहले पंजीकृत हुआ है; ठगी की साइटें अक्सर बिल्कुल नई होती हैं।",
        "mr": "{subject} फक्त {days} दिवसांपूर्वी नोंदणीकृत झाले आहे; फसव्या साइट सहसा अगदी नवीन असतात.",
    },
    "domain_new": {
        "en": "{subject} was registered only {days} days ago (less than a month).",
        "hi": "{subject} केवल {days} दिन पहले पंजीकृत हुआ है (एक महीने से कम)।",
        "mr": "{subject} फक्त {days} दिवसांपूर्वी नोंदणीकृत झाले आहे (एका महिन्यापेक्षा कमी).",
    },
    "domain_recent": {
        "en": "{subject} was registered only {days} days ago (less than three months).",
        "hi": "{subject} केवल {days} दिन पहले पंजीकृत हुआ है (तीन महीने से कम)।",
        "mr": "{subject} फक्त {days} दिवसांपूर्वी नोंदणीकृत झाले आहे (तीन महिन्यांपेक्षा कमी).",
    },
    "domain_not_registered": {
        "en": "{subject} is not registered any more; the link is dead.",
        "hi": "{subject} अब पंजीकृत नहीं है; लिंक मृत है।",
        "mr": "{subject} आता नोंदणीकृत नाही; लिंक मृत आहे.",
    },
    "age_unknown": {
        "en": "The registration date of {subject} could not be found.",
        "hi": "{subject} की पंजीकरण तिथि नहीं मिल सकी।",
        "mr": "{subject} ची नोंदणी तारीख सापडली नाही.",
    },
    # ---- threat intelligence
    "listed_openphish": {
        "en": "The link {subject} is on the OpenPhish list of known phishing pages.",
        "hi": "लिंक {subject} OpenPhish की ज्ञात फ़िशिंग पेजों की सूची में है।",
        "mr": "लिंक {subject} OpenPhish च्या ज्ञात फिशिंग पेजांच्या यादीत आहे.",
    },
    "listed_urlhaus": {
        "en": "The link {subject} is on the URLhaus list of known malware links.",
        "hi": "लिंक {subject} URLhaus की ज्ञात मैलवेयर लिंक की सूची में है।",
        "mr": "लिंक {subject} URLhaus च्या ज्ञात मालवेअर लिंकच्या यादीत आहे.",
    },
    "host_listed_openphish": {
        "en": "Other pages on {subject} are on the OpenPhish list of phishing pages.",
        "hi": "{subject} के अन्य पेज OpenPhish की फ़िशिंग सूची में हैं।",
        "mr": "{subject} वरील इतर पेज OpenPhish च्या फिशिंग यादीत आहेत.",
    },
    "host_listed_urlhaus": {
        "en": "Other pages on {subject} are on the URLhaus malware list.",
        "hi": "{subject} के अन्य पेज URLhaus की मैलवेयर सूची में हैं।",
        "mr": "{subject} वरील इतर पेज URLhaus च्या मालवेअर यादीत आहेत.",
    },
    "safe_browsing_social_engineering": {
        "en": "Google Safe Browsing flags {subject} as a deceptive (phishing) page.",
        "hi": "Google Safe Browsing {subject} को धोखा देने वाला (फ़िशिंग) पेज बताता है।",
        "mr": "Google Safe Browsing {subject} ला फसवे (फिशिंग) पेज म्हणून चिन्हांकित करते.",
    },
    "safe_browsing_malware": {
        "en": "Google Safe Browsing flags {subject} as spreading malware.",
        "hi": "Google Safe Browsing {subject} को मैलवेयर फैलाने वाला बताता है।",
        "mr": "Google Safe Browsing {subject} ला मालवेअर पसरवणारे म्हणून चिन्हांकित करते.",
    },
    "safe_browsing_unwanted_software": {
        "en": "Google Safe Browsing flags {subject} as offering unwanted software.",
        "hi": "Google Safe Browsing {subject} को अनचाहा सॉफ़्टवेयर देने वाला बताता है।",
        "mr": "Google Safe Browsing {subject} ला नको असलेले सॉफ्टवेअर देणारे म्हणून चिन्हांकित करते.",
    },
    "safe_browsing_potentially_harmful_application": {
        "en": "Google Safe Browsing flags {subject} as offering a potentially harmful app.",
        "hi": "Google Safe Browsing {subject} को संभावित हानिकारक ऐप देने वाला बताता है।",
        "mr": "Google Safe Browsing {subject} ला संभाव्य हानिकारक अ‍ॅप देणारे म्हणून चिन्हांकित करते.",
    },
    # ---- attachments
    "dangerous_type": {
        "en": "The attachment '{subject}' is a program/script file type that can harm your device.",
        "hi": "अटैचमेंट '{subject}' ऐसे प्रोग्राम/स्क्रिप्ट प्रकार की फ़ाइल है जो आपके डिवाइस को नुकसान पहुँचा सकती है।",
        "mr": "संलग्नक '{subject}' हा प्रोग्राम/स्क्रिप्ट प्रकारची फाइल आहे जी तुमच्या उपकरणाला हानी पोहोचवू शकते.",
    },
    "double_extension": {
        "en": "The attachment '{subject}' pretends to be a harmless document but is really a program.",
        "hi": "अटैचमेंट '{subject}' हानिरहित दस्तावेज़ होने का नाटक करता है, पर असल में प्रोग्राम है।",
        "mr": "संलग्नक '{subject}' निरुपद्रवी दस्तऐवज असल्याचे भासवते, पण प्रत्यक्षात प्रोग्राम आहे.",
    },
    "type_mismatch": {
        "en": "The attachment '{subject}' is not the kind of file its name claims.",
        "hi": "अटैचमेंट '{subject}' उस प्रकार की फ़ाइल नहीं है जैसा उसका नाम बताता है।",
        "mr": "संलग्नक '{subject}' हे त्याच्या नावाने सांगितलेल्या प्रकारची फाइल नाही.",
    },
    "macro_office": {
        "en": "The attachment '{subject}' is an Office file that can run hidden macros.",
        "hi": "अटैचमेंट '{subject}' ऐसी Office फ़ाइल है जो छिपे मैक्रो चला सकती है।",
        "mr": "संलग्नक '{subject}' ही Office फाइल आहे जी लपलेले मॅक्रो चालवू शकते.",
    },
    "password_protected_archive": {
        "en": "The attachment '{subject}' is a password-protected archive, used to dodge virus scanners.",
        "hi": "अटैचमेंट '{subject}' पासवर्ड-सुरक्षित आर्काइव है, जिसका उपयोग वायरस स्कैनर से बचने के लिए होता है।",
        "mr": "संलग्नक '{subject}' हे पासवर्ड-संरक्षित आर्काइव्ह आहे, जे व्हायरस स्कॅनर चुकवण्यासाठी वापरले जाते.",
    },
    # ---- machine learning
    "ml_text_high": {
        "en": "The wording of the message resembles known scam emails (model confidence {pct}%).",
        "hi": "संदेश की भाषा ज्ञात धोखाधड़ी वाले ईमेल से मिलती है (मॉडल विश्वास {pct}%)।",
        "mr": "संदेशाची भाषा ज्ञात फसव्या ईमेलसारखी आहे (मॉडेल विश्वास {pct}%).",
    },
    "ml_url_high": {
        "en": "The link {subject} has the shape of known phishing addresses (model confidence {pct}%).",
        "hi": "लिंक {subject} का रूप ज्ञात फ़िशिंग पतों जैसा है (मॉडल विश्वास {pct}%)।",
        "mr": "लिंक {subject} चे स्वरूप ज्ञात फिशिंग पत्त्यांसारखे आहे (मॉडेल विश्वास {pct}%).",
    },
    # ---- good signs (negative points)
    "sender_verified": {
        "en": "Good sign: the email really comes from {domain} ({brand}) and passes its authentication checks.",
        "hi": "अच्छा संकेत: ईमेल सचमुच {domain} ({brand}) से आया है और उसकी प्रमाणीकरण जाँच पास करता है।",
        "mr": "चांगले चिन्ह: ईमेल खरोखर {domain} ({brand}) कडून आला आहे आणि त्याची प्रमाणीकरण तपासणी पास करतो.",
    },
    "dmarc_pass": {
        "en": "Good sign: the email passes the sender domain's DMARC authentication ({domain}).",
        "hi": "अच्छा संकेत: ईमेल भेजने वाले डोमेन ({domain}) की DMARC प्रमाणीकरण जाँच पास करता है।",
        "mr": "चांगले चिन्ह: ईमेल पाठवणाऱ्या डोमेनची ({domain}) DMARC प्रमाणीकरण तपासणी पास करतो.",
    },
}

# Reasons that lower the score are shown separately as "good signs".
LIMITATIONS: dict[str, dict[str, str]] = {
    "headers_limited": {
        "en": "Header checks were limited because the original email headers are missing. Forward the email as an attachment for a full check.",
        "hi": "मूल ईमेल हेडर न होने से हेडर जाँच सीमित रही। पूरी जाँच के लिए ईमेल को अटैचमेंट के रूप में फ़ॉरवर्ड करें।",
        "mr": "मूळ ईमेल हेडर नसल्याने हेडर तपासणी मर्यादित राहिली. पूर्ण तपासणीसाठी ईमेल अटॅचमेंट म्हणून फॉरवर्ड करा.",
    },
    "dns_incomplete": {
        "en": "Some sender-authentication lookups failed (network problem), so confidence is lower.",
        "hi": "कुछ प्रेषक-प्रमाणीकरण खोजें विफल रहीं (नेटवर्क समस्या), इसलिए विश्वसनीयता कम है।",
        "mr": "काही पाठवणारा-प्रमाणीकरण शोध अयशस्वी झाले (नेटवर्क समस्या), त्यामुळे विश्वासार्हता कमी आहे.",
    },
    "links_not_traced": {
        "en": "Some links could not be opened for inspection, so their destinations are unknown.",
        "hi": "कुछ लिंक जाँच के लिए खोले नहीं जा सके, इसलिए उनके गंतव्य अज्ञात हैं।",
        "mr": "काही लिंक तपासणीसाठी उघडता आल्या नाहीत, त्यामुळे त्यांची गंतव्ये अज्ञात आहेत.",
    },
    "no_threat_feeds": {
        "en": "The local threat-intelligence lists are empty, so known-bad links may be missed.",
        "hi": "स्थानीय खतरा-सूचना सूचियाँ खाली हैं, इसलिए ज्ञात बुरे लिंक छूट सकते हैं।",
        "mr": "स्थानिक धोका-माहिती याद्या रिकाम्या आहेत, त्यामुळे ज्ञात वाईट लिंक सुटू शकतात.",
    },
    "safe_browsing_unavailable": {
        "en": "Google Safe Browsing could not be reached.",
        "hi": "Google Safe Browsing तक पहुँच नहीं हो सकी।",
        "mr": "Google Safe Browsing पर्यंत पोहोचता आले नाही.",
    },
    "ml_unavailable": {
        "en": "The machine-learning models are not available.",
        "hi": "मशीन-लर्निंग मॉडल उपलब्ध नहीं हैं।",
        "mr": "मशीन-लर्निंग मॉडेल उपलब्ध नाहीत.",
    },
    "offline_mode": {
        "en": "Offline mode: no live network checks were made (DNS, links, domain age, threat lists).",
        "hi": "ऑफ़लाइन मोड: कोई लाइव नेटवर्क जाँच (DNS, लिंक, डोमेन आयु, खतरा सूची) नहीं की गई।",
        "mr": "ऑफलाइन मोड: कोणतीही थेट नेटवर्क तपासणी (DNS, लिंक, डोमेन वय, धोका यादी) केली नाही.",
    },
}

UI: dict[str, dict] = {
    "en": {
        "verdict": {"Safe": "Safe", "Suspicious": "Suspicious", "Scam": "Scam"},
        "headline": {
            "Safe": "No strong signs of a scam were found (risk {score}/100).",
            "Suspicious": "This message has warning signs (risk {score}/100). Be careful.",
            "Scam": "This looks like a scam (risk {score}/100). Do not trust it.",
        },
        "advice": {
            "Safe": ["Even so, never share your OTP, PIN or password with anyone.",
                     "If something feels wrong, contact the company through its official website or app."],
            "Suspicious": ["Do not click links or open attachments in this message.",
                           "Check by contacting the company through its official website or app, not through this email.",
                           "Never share your OTP, PIN or password."],
            "Scam": ["Do not click any link, open any attachment or reply.",
                     "Never share your OTP, PIN, card details or password.",
                     "If you already paid or shared details, call your bank and the 1930 cyber-crime helpline immediately.",
                     "Report it at cybercrime.gov.in (use the complaint summary from this report)."],
        },
        "complaint_steps": ["Open https://cybercrime.gov.in and choose the category for online financial fraud / other cyber crime.",
                            "Paste the summary below into the incident description and attach screenshots if you have them.",
                            "If money was lost, call 1930 at once: quick reporting improves the chance of freezing the transfer.",
                            "ScamShield does not file anything for you; you submit the report yourself."],
    },
    "hi": {
        "verdict": {"Safe": "सुरक्षित", "Suspicious": "संदिग्ध", "Scam": "धोखाधड़ी"},
        "headline": {
            "Safe": "धोखाधड़ी के कोई मज़बूत संकेत नहीं मिले (जोखिम {score}/100)।",
            "Suspicious": "इस संदेश में चेतावनी के संकेत हैं (जोखिम {score}/100)। सावधान रहें।",
            "Scam": "यह धोखाधड़ी लगती है (जोखिम {score}/100)। इस पर भरोसा न करें।",
        },
        "advice": {
            "Safe": ["फिर भी अपना OTP, PIN या पासवर्ड किसी के साथ साझा न करें।",
                     "कुछ गड़बड़ लगे तो कंपनी की आधिकारिक वेबसाइट या ऐप से संपर्क करें।"],
            "Suspicious": ["इस संदेश के लिंक पर क्लिक न करें और अटैचमेंट न खोलें।",
                           "इस ईमेल के बजाय कंपनी की आधिकारिक वेबसाइट या ऐप से संपर्क करके जाँचें।",
                           "अपना OTP, PIN या पासवर्ड कभी साझा न करें।"],
            "Scam": ["किसी लिंक पर क्लिक न करें, अटैचमेंट न खोलें और जवाब न दें।",
                     "अपना OTP, PIN, कार्ड विवरण या पासवर्ड कभी साझा न करें।",
                     "यदि आप भुगतान कर चुके हैं या जानकारी दे चुके हैं, तो तुरंत अपने बैंक और 1930 साइबर-अपराध हेल्पलाइन को कॉल करें।",
                     "cybercrime.gov.in पर शिकायत दर्ज करें (इस रिपोर्ट का शिकायत-सारांश उपयोग करें)।"],
        },
        "complaint_steps": ["https://cybercrime.gov.in खोलें और ऑनलाइन वित्तीय धोखाधड़ी / अन्य साइबर अपराध की श्रेणी चुनें।",
                            "नीचे दिया सारांश घटना के विवरण में चिपकाएँ और हो सके तो स्क्रीनशॉट जोड़ें।",
                            "यदि पैसे गए हैं तो तुरंत 1930 पर कॉल करें: जल्दी रिपोर्ट करने से लेन-देन रोके जाने की संभावना बढ़ती है।",
                            "ScamShield आपकी ओर से कुछ दर्ज नहीं करता; शिकायत आप स्वयं दर्ज करते हैं।"],
    },
    "mr": {
        "verdict": {"Safe": "सुरक्षित", "Suspicious": "संशयास्पद", "Scam": "फसवणूक"},
        "headline": {
            "Safe": "फसवणुकीची कोणतीही ठळक चिन्हे आढळली नाहीत (जोखीम {score}/100).",
            "Suspicious": "या संदेशात सावधगिरीची चिन्हे आहेत (जोखीम {score}/100). काळजी घ्या.",
            "Scam": "ही फसवणूक वाटते (जोखीम {score}/100). यावर विश्वास ठेवू नका.",
        },
        "advice": {
            "Safe": ["तरीही तुमचा OTP, PIN किंवा पासवर्ड कोणालाही सांगू नका.",
                     "काही चुकीचे वाटल्यास कंपनीच्या अधिकृत वेबसाइट किंवा अ‍ॅपवरून संपर्क साधा."],
            "Suspicious": ["या संदेशातील लिंकवर क्लिक करू नका आणि संलग्नक उघडू नका.",
                           "या ईमेलऐवजी कंपनीच्या अधिकृत वेबसाइट किंवा अ‍ॅपवरून संपर्क साधून खात्री करा.",
                           "तुमचा OTP, PIN किंवा पासवर्ड कधीही सांगू नका."],
            "Scam": ["कोणत्याही लिंकवर क्लिक करू नका, संलग्नक उघडू नका आणि उत्तर देऊ नका.",
                     "तुमचा OTP, PIN, कार्डचा तपशील किंवा पासवर्ड कधीही सांगू नका.",
                     "तुम्ही पैसे भरले असतील किंवा माहिती दिली असेल तर लगेच तुमच्या बँकेला आणि 1930 सायबर-गुन्हे हेल्पलाइनला फोन करा.",
                     "cybercrime.gov.in वर तक्रार नोंदवा (या अहवालातील तक्रार-सारांश वापरा)."],
        },
        "complaint_steps": ["https://cybercrime.gov.in उघडा आणि ऑनलाइन आर्थिक फसवणूक / इतर सायबर गुन्हा ही श्रेणी निवडा.",
                            "खालील सारांश घटनेच्या वर्णनात चिकटवा आणि शक्य असल्यास स्क्रीनशॉट जोडा.",
                            "पैसे गेले असतील तर लगेच 1930 वर फोन करा: लवकर तक्रार केल्यास व्यवहार थांबवण्याची शक्यता वाढते.",
                            "ScamShield तुमच्या वतीने काहीही दाखल करत नाही; तक्रार तुम्ही स्वतः दाखल करता."],
    },
}


FORWARD_HOWTO: dict[str, str] = {
    "en": ("How to forward as an attachment so ScamShield can check the sender and headers: "
           "Gmail (computer): open the email, click the ⋮ (More) menu, choose 'Forward as attachment'. "
           "Outlook: select the email, then Home > Forward > Forward as Attachment. "
           "Apple Mail: select the email, then Message > Forward as Attachment. "
           "(The Gmail phone app cannot do this; please use a computer.)"),
    "hi": ("अटैचमेंट के रूप में फ़ॉरवर्ड कैसे करें, ताकि ScamShield भेजने वाले और हेडर की जाँच कर सके: "
           "Gmail (कंप्यूटर): ईमेल खोलें, ⋮ (अधिक) मेनू पर क्लिक करें और 'अटैचमेंट के रूप में फ़ॉरवर्ड करें' चुनें। "
           "Outlook: ईमेल चुनें, फिर Home > Forward > Forward as Attachment। "
           "Apple Mail: ईमेल चुनें, फिर Message > Forward as Attachment। "
           "(Gmail का फ़ोन ऐप यह नहीं कर सकता; कृपया कंप्यूटर का उपयोग करें।)"),
    "mr": ("अटॅचमेंट म्हणून फॉरवर्ड कसे करावे, जेणेकरून ScamShield पाठवणाऱ्याची आणि हेडरची तपासणी करू शकेल: "
           "Gmail (संगणक): ईमेल उघडा, ⋮ (अधिक) मेनूवर क्लिक करा आणि 'अटॅचमेंट म्हणून फॉरवर्ड करा' निवडा. "
           "Outlook: ईमेल निवडा, मग Home > Forward > Forward as Attachment. "
           "Apple Mail: ईमेल निवडा, मग Message > Forward as Attachment. "
           "(Gmail चे फोन अ‍ॅप हे करू शकत नाही; कृपया संगणक वापरा.)"),
}

REPLY_TEXT: dict[str, dict[str, str]] = {
    "greeting": {
        "en": "Here is the ScamShield result for the email you sent us.",
        "hi": "आपके भेजे गए ईमेल के लिए ScamShield का परिणाम यह है।",
        "mr": "तुम्ही पाठवलेल्या ईमेलसाठी ScamShield चा निकाल येथे आहे.",
    },
    "why": {"en": "Why", "hi": "कारण", "mr": "कारणे"},
    "good_signs": {"en": "Good signs", "hi": "अच्छे संकेत", "mr": "चांगली चिन्हे"},
    "what_to_do": {"en": "What to do", "hi": "क्या करें", "mr": "काय करावे"},
    "limits": {"en": "Limits of this check", "hi": "इस जाँच की सीमाएँ", "mr": "या तपासणीच्या मर्यादा"},
    "complaint": {"en": "Complaint summary (copy and paste)", "hi": "शिकायत सारांश (कॉपी करके चिपकाएँ)",
                  "mr": "तक्रार सारांश (कॉपी करून चिकटवा)"},
    "footer": {
        "en": "Automated analysis; it can be wrong. Links are shown defanged (hxxp) on purpose so they cannot be clicked by mistake.",
        "hi": "यह स्वचालित विश्लेषण है और गलत भी हो सकता है। लिंक जानबूझकर निष्क्रिय रूप (hxxp) में दिखाए गए हैं ताकि गलती से क्लिक न हो।",
        "mr": "हे स्वयंचलित विश्लेषण आहे आणि चुकीचे असू शकते. लिंक जाणूनबुजून निष्क्रिय स्वरूपात (hxxp) दाखवल्या आहेत जेणेकरून चुकून क्लिक होऊ नये.",
    },
    "failed": {
        "en": "Sorry, we could not analyse your email. Please try again in a few minutes, forwarding it as an attachment.",
        "hi": "क्षमा करें, हम आपके ईमेल का विश्लेषण नहीं कर सके। कृपया कुछ मिनट बाद इसे अटैचमेंट के रूप में फ़ॉरवर्ड करके फिर कोशिश करें।",
        "mr": "क्षमस्व, आम्ही तुमच्या ईमेलचे विश्लेषण करू शकलो नाही. कृपया काही मिनिटांनी अटॅचमेंट म्हणून फॉरवर्ड करून पुन्हा प्रयत्न करा.",
    },
}


class _Params(dict):
    def __missing__(self, key):
        return "?"


def render(code: str, params: dict, lang: str = "en") -> str:
    table = REASONS.get(code) or LIMITATIONS.get(code)
    if not table:
        return code
    template = table.get(lang) or table["en"]
    return template.format_map(_Params({k: v for k, v in params.items() if v is not None}))


def render_all(code: str, params: dict) -> dict[str, str]:
    return {lang: render(code, params, lang) for lang in LANGS}
