// UI strings in English, Hindi and Marathi. Missing keys fall back to English.
export const LANGS = { en: "English", hi: "हिन्दी", mr: "मराठी" };

export const T = {
  en: {
    skip: "Skip to content", nav_check: "Check", nav_inbox: "Inbox", nav_dns: "DNS Inspector", nav_lab: "Protocol Lab", nav_admin: "Admin",
    login: "Log in", logout: "Log out", register: "Register", language: "Language",
    home_title: "Is this email or link a scam?", home_lead: "Paste a suspicious link, message or e-mail headers, or upload an .eml file. You get a plain-language verdict, a 0–100 risk score and the reasons — in English, Hindi and Marathi.",
    tab_paste: "Paste", tab_upload: "Upload .eml", input_type: "What are you pasting?", auto: "Detect automatically", link: "A link", text: "Message text", headers: "E-mail with headers",
    paste_label: "Paste here", check_btn: "Check now", checking_btn: "Sending…", example_btn: "Try an example scam", upload_label: "Drop an .eml file here", upload_hint: "or choose a file (max 10 MB). The file is analysed, never opened or run.", choose_file: "Choose file",
    forward_title: "Or forward it by e-mail", forward_body: "Forward the suspicious e-mail as an attachment to this address and you will get the report back in about a minute:", forward_how: "In Gmail on a computer: open the e-mail → ⋮ More → Forward as attachment.",
    privacy_note: "Your input is analysed on the ScamShield server. Raw e-mails are deleted after 30 days.",
    tab_overview: "Overview", tab_headers: "Headers & hop map", tab_auth: "Authentication", tab_links: "Links & redirects", tab_cert: "Certificate", tab_mime: "MIME tree", tab_network: "Network", tab_ml: "ML scores", tab_layers: "Layers", tab_complaint: "Complaint helper",
    checking: "Checking…", queued: "Waiting for a worker…", running: "Analysing (DNS, links, certificates)…", failed: "The analysis failed. Please try again.",
    risk_score: "Risk score", reasons: "Why this verdict", good_signs: "Good signs", what_to_do: "What to do", limitations: "Limits of this check", confidence: "Confidence",
    copy: "Copy", copied: "Copied!", complaint_title: "Complaint summary", complaint_note: "ScamShield never files anything for you. Review the text, then submit it yourself.", open_portal: "Open cybercrime.gov.in", call_1930: "Call 1930 helpline",
    inbox_title: "Webmail-style inbox", inbox_lead: "Connect your mailbox over POP3 (TLS). Your password stays in server memory for 15 minutes and is never stored.", connect: "Connect", disconnect: "Disconnect", refresh: "Refresh", scan_selected: "Scan selected", scan_all: "Scan all shown",
    host: "POP3 server", email_addr: "E-mail address", app_password: "App password", subject: "Subject", from: "From", date: "Date", status: "Risk", open: "Open",
    login_needed: "Please log in to use this page.",
    dns_title: "DNS Packet Inspector", dns_lead: "Our own DNS resolver (sockets + struct, no library) sends a real query and shows the raw bytes and every decoded field.", dns_name: "Domain name", dns_type: "Record type", dns_server: "DNS server", dns_tcp: "Force TCP (port 53)", dns_send: "Send query",
    lab_title: "Protocol Lab", lab_lead: "Watch real protocol conversations: a TCP connection check and a live POP3 session (passwords are masked).",
    admin_title: "Admin dashboard", scans_total: "Scans", users_total: "Users", by_verdict: "Verdicts", per_day: "Scans per day (14 days)", top_domains: "Top look-alike domains", recent_scams: "Recent scams", jobs: "Job queue",
    email: "E-mail", password: "Password", confirm_password: "Repeat password", submit: "Submit",
    footer: "ScamShield · Computer Network Technology project · Vishwakarma Institute of Technology, Pune",
  },
  hi: {
    skip: "सामग्री पर जाएँ", nav_check: "जाँच", nav_inbox: "इनबॉक्स", nav_dns: "DNS निरीक्षक", nav_lab: "प्रोटोकॉल लैब", nav_admin: "एडमिन",
    login: "लॉग इन", logout: "लॉग आउट", register: "पंजीकरण", language: "भाषा",
    home_title: "क्या यह ईमेल या लिंक धोखाधड़ी है?", home_lead: "कोई संदिग्ध लिंक, संदेश या ईमेल हेडर चिपकाएँ, या .eml फ़ाइल अपलोड करें। आपको सरल भाषा में निर्णय, 0–100 जोखिम स्कोर और कारण मिलेंगे — अंग्रेज़ी, हिंदी और मराठी में।",
    tab_paste: "चिपकाएँ", tab_upload: ".eml अपलोड", input_type: "आप क्या चिपका रहे हैं?", auto: "अपने-आप पहचानें", link: "लिंक", text: "संदेश का पाठ", headers: "हेडर सहित ईमेल",
    paste_label: "यहाँ चिपकाएँ", check_btn: "अभी जाँचें", checking_btn: "भेजा जा रहा है…", example_btn: "एक उदाहरण आज़माएँ", upload_label: "यहाँ .eml फ़ाइल छोड़ें", upload_hint: "या फ़ाइल चुनें (अधिकतम 10 MB)। फ़ाइल का विश्लेषण होता है, उसे खोला या चलाया नहीं जाता।", choose_file: "फ़ाइल चुनें",
    forward_title: "या ईमेल से फ़ॉरवर्ड करें", forward_body: "संदिग्ध ईमेल को अटैचमेंट के रूप में इस पते पर फ़ॉरवर्ड करें; लगभग एक मिनट में रिपोर्ट वापस मिलेगी:", forward_how: "कंप्यूटर पर Gmail में: ईमेल खोलें → ⋮ अधिक → अटैचमेंट के रूप में फ़ॉरवर्ड करें।",
    privacy_note: "आपकी जानकारी ScamShield सर्वर पर विश्लेषित होती है। कच्चे ईमेल 30 दिन बाद हटा दिए जाते हैं।",
    tab_overview: "सारांश", tab_headers: "हेडर और मार्ग मानचित्र", tab_auth: "प्रमाणीकरण", tab_links: "लिंक और रीडायरेक्ट", tab_cert: "प्रमाणपत्र", tab_mime: "MIME संरचना", tab_network: "नेटवर्क", tab_ml: "ML स्कोर", tab_layers: "परतें", tab_complaint: "शिकायत सहायक",
    checking: "जाँच हो रही है…", queued: "वर्कर की प्रतीक्षा…", running: "विश्लेषण जारी (DNS, लिंक, प्रमाणपत्र)…", failed: "विश्लेषण विफल रहा। कृपया फिर कोशिश करें।",
    risk_score: "जोखिम स्कोर", reasons: "यह निर्णय क्यों", good_signs: "अच्छे संकेत", what_to_do: "क्या करें", limitations: "इस जाँच की सीमाएँ", confidence: "विश्वसनीयता",
    copy: "कॉपी", copied: "कॉपी हो गया!", complaint_title: "शिकायत सारांश", complaint_note: "ScamShield आपकी ओर से कुछ दर्ज नहीं करता। पाठ जाँचें और स्वयं जमा करें।", open_portal: "cybercrime.gov.in खोलें", call_1930: "1930 हेल्पलाइन पर कॉल करें",
    inbox_title: "वेबमेल-शैली इनबॉक्स", inbox_lead: "अपना मेलबॉक्स POP3 (TLS) से जोड़ें। आपका पासवर्ड 15 मिनट तक सर्वर की मेमोरी में रहता है और कभी सहेजा नहीं जाता।", connect: "जोड़ें", disconnect: "अलग करें", refresh: "ताज़ा करें", scan_selected: "चुने हुए जाँचें", scan_all: "दिखाए गए सब जाँचें",
    host: "POP3 सर्वर", email_addr: "ईमेल पता", app_password: "ऐप पासवर्ड", subject: "विषय", from: "भेजने वाला", date: "तारीख", status: "जोखिम", open: "खोलें",
    login_needed: "इस पेज के लिए कृपया लॉग इन करें।",
    dns_title: "DNS पैकेट निरीक्षक", dns_lead: "हमारा अपना DNS रिज़ॉल्वर (सॉकेट + struct, कोई लाइब्रेरी नहीं) असली क्वेरी भेजता है और कच्चे बाइट व हर डिकोड फ़ील्ड दिखाता है।", dns_name: "डोमेन नाम", dns_type: "रिकॉर्ड प्रकार", dns_server: "DNS सर्वर", dns_tcp: "TCP (पोर्ट 53) लागू करें", dns_send: "क्वेरी भेजें",
    lab_title: "प्रोटोकॉल लैब", lab_lead: "असली प्रोटोकॉल बातचीत देखें: TCP कनेक्शन जाँच और लाइव POP3 सत्र (पासवर्ड छिपे रहते हैं)।",
    admin_title: "एडमिन डैशबोर्ड", scans_total: "जाँचें", users_total: "उपयोगकर्ता", by_verdict: "निर्णय", per_day: "प्रतिदिन जाँचें (14 दिन)", top_domains: "शीर्ष नकली डोमेन", recent_scams: "हाल की धोखाधड़ी", jobs: "जॉब कतार",
    email: "ईमेल", password: "पासवर्ड", confirm_password: "पासवर्ड दोबारा", submit: "जमा करें",
    footer: "ScamShield · कंप्यूटर नेटवर्क टेक्नोलॉजी परियोजना · विश्वकर्मा इंस्टीट्यूट ऑफ़ टेक्नोलॉजी, पुणे",
  },
  mr: {
    skip: "मजकुराकडे जा", nav_check: "तपासणी", nav_inbox: "इनबॉक्स", nav_dns: "DNS निरीक्षक", nav_lab: "प्रोटोकॉल लॅब", nav_admin: "अ‍ॅडमिन",
    login: "लॉग इन", logout: "लॉग आउट", register: "नोंदणी", language: "भाषा",
    home_title: "हा ईमेल किंवा लिंक फसवणूक आहे का?", home_lead: "संशयास्पद लिंक, संदेश किंवा ईमेल हेडर चिकटवा, किंवा .eml फाइल अपलोड करा. तुम्हाला सोप्या भाषेत निकाल, 0–100 जोखीम गुण आणि कारणे मिळतील — इंग्रजी, हिंदी आणि मराठीत.",
    tab_paste: "चिकटवा", tab_upload: ".eml अपलोड", input_type: "तुम्ही काय चिकटवत आहात?", auto: "आपोआप ओळखा", link: "लिंक", text: "संदेशाचा मजकूर", headers: "हेडरसह ईमेल",
    paste_label: "इथे चिकटवा", check_btn: "आता तपासा", checking_btn: "पाठवत आहे…", example_btn: "एक उदाहरण वापरून पहा", upload_label: "इथे .eml फाइल टाका", upload_hint: "किंवा फाइल निवडा (कमाल 10 MB). फाइलचे विश्लेषण होते, ती उघडली किंवा चालवली जात नाही.", choose_file: "फाइल निवडा",
    forward_title: "किंवा ईमेलने फॉरवर्ड करा", forward_body: "संशयास्पद ईमेल अटॅचमेंट म्हणून या पत्त्यावर फॉरवर्ड करा; सुमारे एका मिनिटात अहवाल परत मिळेल:", forward_how: "संगणकावरील Gmail मध्ये: ईमेल उघडा → ⋮ अधिक → अटॅचमेंट म्हणून फॉरवर्ड करा.",
    privacy_note: "तुमची माहिती ScamShield सर्व्हरवर विश्लेषित होते. कच्चे ईमेल 30 दिवसांनी हटवले जातात.",
    tab_overview: "सारांश", tab_headers: "हेडर आणि मार्ग नकाशा", tab_auth: "प्रमाणीकरण", tab_links: "लिंक आणि रीडायरेक्ट", tab_cert: "प्रमाणपत्र", tab_mime: "MIME रचना", tab_network: "नेटवर्क", tab_ml: "ML गुण", tab_layers: "स्तर", tab_complaint: "तक्रार सहाय्यक",
    checking: "तपासत आहे…", queued: "वर्करची प्रतीक्षा…", running: "विश्लेषण सुरू (DNS, लिंक, प्रमाणपत्र)…", failed: "विश्लेषण अयशस्वी झाले. कृपया पुन्हा प्रयत्न करा.",
    risk_score: "जोखीम गुण", reasons: "हा निकाल का", good_signs: "चांगली चिन्हे", what_to_do: "काय करावे", limitations: "या तपासणीच्या मर्यादा", confidence: "विश्वासार्हता",
    copy: "कॉपी", copied: "कॉपी झाले!", complaint_title: "तक्रार सारांश", complaint_note: "ScamShield तुमच्या वतीने काहीही दाखल करत नाही. मजकूर तपासा आणि स्वतः सादर करा.", open_portal: "cybercrime.gov.in उघडा", call_1930: "1930 हेल्पलाइनला फोन करा",
    inbox_title: "वेबमेल-शैलीचा इनबॉक्स", inbox_lead: "तुमचा मेलबॉक्स POP3 (TLS) ने जोडा. तुमचा पासवर्ड 15 मिनिटे सर्व्हरच्या मेमरीत राहतो आणि कधीही साठवला जात नाही.", connect: "जोडा", disconnect: "वेगळे करा", refresh: "ताजे करा", scan_selected: "निवडलेले तपासा", scan_all: "दाखवलेले सर्व तपासा",
    host: "POP3 सर्व्हर", email_addr: "ईमेल पत्ता", app_password: "अ‍ॅप पासवर्ड", subject: "विषय", from: "पाठवणारा", date: "तारीख", status: "जोखीम", open: "उघडा",
    login_needed: "या पानासाठी कृपया लॉग इन करा.",
    dns_title: "DNS पॅकेट निरीक्षक", dns_lead: "आमचा स्वतःचा DNS रिझॉल्व्हर (सॉकेट + struct, कोणतीही लायब्ररी नाही) खरी क्वेरी पाठवतो आणि कच्चे बाइट व प्रत्येक डिकोड फील्ड दाखवतो.", dns_name: "डोमेन नाव", dns_type: "रेकॉर्ड प्रकार", dns_server: "DNS सर्व्हर", dns_tcp: "TCP (पोर्ट 53) सक्ती", dns_send: "क्वेरी पाठवा",
    lab_title: "प्रोटोकॉल लॅब", lab_lead: "खरे प्रोटोकॉल संवाद पहा: TCP कनेक्शन तपासणी आणि थेट POP3 सत्र (पासवर्ड लपवलेले असतात).",
    admin_title: "अ‍ॅडमिन डॅशबोर्ड", scans_total: "तपासण्या", users_total: "वापरकर्ते", by_verdict: "निकाल", per_day: "दररोज तपासण्या (14 दिवस)", top_domains: "शीर्ष बनावट डोमेन", recent_scams: "अलीकडील फसवणूक", jobs: "जॉब रांग",
    email: "ईमेल", password: "पासवर्ड", confirm_password: "पासवर्ड पुन्हा", submit: "सादर करा",
    footer: "ScamShield · संगणक नेटवर्क तंत्रज्ञान प्रकल्प · विश्वकर्मा इन्स्टिट्यूट ऑफ टेक्नॉलॉजी, पुणे",
  },
};

let current = "en";
try { current = localStorage.getItem("lang") || "en"; } catch { /* storage may be blocked: stay on English */ }
if (!T[current]) current = "en";

export const getLang = () => current;
export const t = (key) => T[current]?.[key] ?? T.en[key] ?? key;

export function setLang(lang) {
  if (!T[lang]) return;
  current = lang;
  try { localStorage.setItem("lang", lang); } catch { /* ignore */ }
  document.documentElement.lang = lang;
  applyI18n();
  document.dispatchEvent(new CustomEvent("langchange", { detail: lang }));
}

export function applyI18n(root = document) {
  root.querySelectorAll("[data-i18n]").forEach((node) => { node.textContent = t(node.dataset.i18n); });
  root.querySelectorAll("[data-i18n-placeholder]").forEach((node) => { node.placeholder = t(node.dataset.i18nPlaceholder); });
}
