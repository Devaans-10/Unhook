/* Fraud Shield: Spot the Hook — Vanilla JS Frontend */

(function () {
  "use strict";

  const SAMPLE_MESSAGES = {
    bank_kyc: {
      channel: "sms",
      audience: "elderly",
      message:
        "URGENT ALERT: Your SBI bank account will be blocked within 2 hours because your KYC is expired. Click http://bit.ly/sbi-kyc-update99 immediately and enter your debit card PIN and OTP to keep your account active.",
    },
    digital_arrest: {
      channel: "call",
      audience: "elderly",
      message:
        "This is a Cyber Crime Cell officer. A parcel in your name with illegal items was seized at customs. You are under digital arrest. Do not tell anyone or hang up, or police will arrest you today. Transfer Rs. 45,000 security deposit to verify your innocence.",
    },
    parcel_sms: {
      channel: "sms",
      audience: "first_time",
      message:
        "URGENT: Your courier parcel is held at customs. Click http://bit.ly/parcel-release99 and pay Rs. 499 clearance fee within 30 minutes or legal action will be taken.",
    },
    family_emergency: {
      channel: "whatsapp",
      audience: "elderly",
      message:
        "Hi Mom, my phone fell in water and broke so I am texting from a friend's number. I had a minor car accident and need Rs. 18,500 right now for the hospital bill. Please send via UPI immediately and don't call Dad, he will worry too much.",
    },
    fake_job: {
      channel: "job_offer",
      audience: "student",
      message:
        "Congratulations! You are selected for a remote internship paying Rs. 45,000/month with no interview needed. Confirm your seat in the next 30 minutes by paying a refundable Rs. 1,499 training kit fee via UPI.",
    },
    safe_clinic: {
      channel: "sms",
      audience: "general",
      message:
        "Reminder: Your dental checkup at City Care Clinic is scheduled for Tuesday, 10:30 AM. Please bring your previous prescription. Call reception at 080-22334455 to reschedule.",
    },
  };

  const HOOK_OPTIONS = [
    { id: "urgency", label: "Urgency & Panic" },
    { id: "fake_authority", label: "Fake Authority" },
    { id: "threats", label: "Threats & Fear" },
    { id: "secrecy", label: "Secrecy & Isolation" },
    { id: "payment_demand", label: "Money / Fee Demand" },
    { id: "otp_pin", label: "OTP / PIN Request" },
    { id: "family_emergency", label: "Family Emergency" },
    { id: "suspicious_link", label: "Suspicious Link" },
    { id: "too_good_to_be_true", label: "Too-Good-To-Be-True Offer" },
  ];

  const VERDICT_LABEL_BY_RISK = {
    high: "HIGH RISK",
    medium: "SUSPICIOUS",
    low: "LOW RISK",
  };

  const VERDICT_PHRASE_BY_RISK = {
    high: "High risk: likely a scam",
    medium: "Suspicious: be careful",
    low: "Low risk: no strong signs",
  };

  const SPEECH_LANG_MAP = {
    en: "en-IN",
    hi: "hi-IN",
    kn: "kn-IN",
    ta: "ta-IN",
    te: "te-IN",
  };

  const TRANSLATIONS = {
    en: {
      sos_btn: "Already clicked or paid?",
      hero_eyebrow: "Calm scam check • Plain English",
      hero_head_before: "Is this call a ",
      hero_head_em: "scam",
      hero_head_after: "?",
      hero_subtitle: "Pause for ten seconds before you click, pay, or read out a code. Paste any worrying text, WhatsApp message, or caller script to spot the pressure trick safely.",
      examples_heading: "Example scam messages (tap one to test):",
      card_bank_label: "Bank SMS",
      card_bank_excerpt: "“Account blocked within 2 hours. Click link and enter debit PIN and OTP.”",
      card_police_label: "Police call",
      card_police_excerpt: "“Parcel seized at customs. You are under digital arrest. Do not tell anyone.”",
      card_parcel_label: "Parcel SMS",
      card_parcel_excerpt: "“Courier held at customs. Pay Rs. 499 clearance fee within 30 minutes.”",
      card_job_label: "Job offer",
      card_job_excerpt: "“Selected with no interview. Pay Rs. 1,499 training fee via UPI to confirm.”",
      tab_check: "Check a message",
      tab_practice: "Practice spotting hooks",
      tab_radar: "Scam radar",
      do_this_now: "Do this now",
      exact_words_heading: "Exact hook words spotted",
      exact_words_note: "Highlighted phrases show where the sender is trying to rush, scare, or trap you.",
      tactics_found_heading: "Pressure tactics found",
      safe_reply_heading: "Safe reply or hang-up script",
      copy_reply_btn: "Copy safe reply",
      family_check_heading: "Ask a family member to check",
      copy_family_btn: "Copy message for family",
      feedback_prompt: "Was this check clear and helpful?",
      fb_yes: "Yes, very clear",
      fb_no: "Still unsure",
      fb_thanks: "Thank you. Your feedback is saved.",
      input_title: "Paste a message or caller script",
      input_note: "Nothing is shared publicly. Check texts, job offers, or what someone said on a call.",
      try_safe_btn: "Try a safe message",
      label_channel: "Where did this arrive?",
      label_audience: "Who is checking?",
      label_message: "Message text",
      message_placeholder: "Paste the SMS, WhatsApp text, or write what the caller told you...",
      check_btn: "Check this message",
      checking_btn: "Checking...",
      clear_btn: "Clear",
      recent_checks_heading: "Recent checks",
      recent_checks_scroll: "Scroll sideways to review",
      sos_modal_title: "Already clicked, shared, or paid?",
      close_btn: "Close",
      sos_modal_intro: "Take one calm breath and follow these steps right away:",
      sos_step_1: "Freeze your bank card & UPI: Call the 24x7 fraud number on the back of your bank card immediately.",
      sos_step_2: "Call 1930 (cyber fraud helpline, India): Dial 1930 or report at cybercrime.gov.in. Outside India, contact your local police cyber unit.",
      sos_step_3: "Remove screen-sharing apps: If a caller asked you to install AnyDesk, TeamViewer, or QuickSupport, turn off internet and uninstall the app.",
      sos_step_4: "Change passwords & PINs from a separate, safe device.",
      sos_step_5: "Tell a trusted family member: Sharing right away helps you protect your account faster.",
      sos_done_btn: "Got it — close",
      helpline_btn: "Call 1930 (cyber fraud helpline, India)",
      footer_reminder: "Remember: Real banks and police never ask for your OTP, PIN, or CVV, and there is no such thing as “digital arrest.”",
      footer_disclaimer: "Unhook helps you spot scam pressure tactics calmly before acting. Always confirm urgent requests directly with your bank or a family member.",
      listen_btn: "Listen to verdict",
      stop_audio_btn: "Stop audio",
      login_btn: "Log in",
      logout_btn: "Log out",
      history_login_prompt: "Log in to see your past checks",
      risk_labels: { high: "HIGH RISK", medium: "SUSPICIOUS", low: "LOW RISK" },
      risk_phrases: { high: "High risk: likely a scam", medium: "Suspicious: be careful", low: "Low risk: no strong signs" },
    },
    hi: {
      sos_btn: "क्या पहले ही क्लिक या भुगतान कर दिया?",
      hero_eyebrow: "शांत जांच • सरल हिंदी",
      hero_head_before: "क्या यह कॉल ",
      hero_head_em: "धोखाधड़ी",
      hero_head_after: " है?",
      hero_subtitle: "क्लिक करने, पैसे भेजने या कोड बताने से पहले 10 सेकंड रुकें। कोई भी संदिग्ध SMS, WhatsApp संदेश या कॉलर की बात यहाँ पेस्ट करें।",
      examples_heading: "उदाहरण संदेश (जांचने के लिए टैप करें):",
      card_bank_label: "बैंक SMS",
      card_bank_excerpt: "“2 घंटे में खाता बंद होगा। लिंक खोलकर डेबिट पिन और OTP दर्ज करें।”",
      card_police_label: "पुलिस कॉल",
      card_police_excerpt: "“कस्टम्स में पार्सल पकड़ा गया। आप डिजिटल अरेस्ट में हैं। किसी को न बताएं।”",
      card_parcel_label: "पार्सल SMS",
      card_parcel_excerpt: "“कूरियर रुका है। 30 मिनट में Rs. 499 शुल्क भरें।”",
      card_job_label: "नौकरी ऑफर",
      card_job_excerpt: "“बिना इंटरव्यू चयन हुआ। पुष्टि के लिए UPI से Rs. 1,499 शुल्क भरें।”",
      tab_check: "संदेश जांचें",
      tab_practice: "अभ्यास करें",
      tab_radar: "स्कैम रडार",
      do_this_now: "अभी यह करें",
      exact_words_heading: "पहचाने गए दबाव के शब्द",
      exact_words_note: "हाइलाइट शब्द दिखाते हैं कि संदेश में डर, जल्दबाज़ी या लालच कहाँ है।",
      tactics_found_heading: "पाए गए धोखाधड़ी के तरीके",
      safe_reply_heading: "सुरक्षित उत्तर या कॉल काटने का वाक्य",
      copy_reply_btn: "उत्तर कॉपी करें",
      family_check_heading: "परिवार के सदस्य से जांच करवाएं",
      copy_family_btn: "परिवार के लिए कॉपी करें",
      feedback_prompt: "क्या यह जानकारी स्पष्ट और मददगार थी?",
      fb_yes: "हाँ, बहुत स्पष्ट",
      fb_no: "अभी संदेह है",
      fb_thanks: "धन्यवाद। आपकी प्रतिक्रिया सहेजी गई।",
      input_title: "संदेश या कॉलर की बात यहाँ लिखें",
      input_note: "कुछ भी सार्वजनिक रूप से साझा नहीं होता। SMS, जॉब ऑफर या कॉल की बात जांचें।",
      try_safe_btn: "सुरक्षित संदेश आज़माएं",
      label_channel: "यह कहाँ से आया?",
      label_audience: "यह किसके लिए है?",
      label_message: "संदेश लिखें या पेस्ट करें",
      message_placeholder: "संदिग्ध SMS, WhatsApp संदेश या कॉलर ने जो कहा वह यहाँ लिखें...",
      check_btn: "संदेश जांचें",
      checking_btn: "जांच हो रही है...",
      clear_btn: "साफ़ करें",
      recent_checks_heading: "हाल की जांचें",
      recent_checks_scroll: "देखने के लिए दाएं-बाएं स्क्रॉल करें",
      sos_modal_title: "क्या आपने क्लिक या भुगतान कर दिया?",
      close_btn: "बंद करें",
      sos_modal_intro: "घबराएं नहीं, तुरंत ये कदम उठाएं:",
      sos_step_1: "बैंक कार्ड और UPI तुरंत ब्लॉक करें: अपने कार्ड के पीछे लिखे 24x7 हेल्पलाइन नंबर पर कॉल करें।",
      sos_step_2: "1930 पर कॉल करें (राष्ट्रीय साइबर अपराध हेल्पलाइन) या cybercrime.gov.in पर रिपोर्ट करें।",
      sos_step_3: "AnyDesk, TeamViewer या QuickSupport जैसे ऐप हटाएं और तुरंत इंटरनेट बंद करें।",
      sos_step_4: "किसी दूसरे सुरक्षित फोन से अपने पासवर्ड और PIN बदलें।",
      sos_step_5: "तुरंत परिवार के किसी भरोसेमंद सदस्य को बताएं।",
      sos_done_btn: "समझ गया — बंद करें",
      helpline_btn: "1930 पर कॉल करें (साइबर फ्रॉड हेल्पलाइन, भारत)",
      footer_reminder: "याद रखें: असली बैंक और पुलिस कभी भी OTP, PIN या CVV नहीं मांगते, और “डिजिटल अरेस्ट” जैसा कुछ नहीं होता।",
      footer_disclaimer: "Unhook आपको रुककर जांच करने में मदद करता है। पैसे या खाते से जुड़े संदेश हमेशा अपने बैंक या परिवार से पुष्टि करें।",
      listen_btn: "परिणाम सुनें",
      stop_audio_btn: "आवाज़ रोकें",
      login_btn: "लॉग इन",
      logout_btn: "लॉग आउट",
      history_login_prompt: "अपनी पिछली जांच देखने के लिए लॉग इन करें",
      risk_labels: { high: "उच्च जोखिम (HIGH RISK)", medium: "संदिग्ध (SUSPICIOUS)", low: "कम जोखिम (LOW RISK)" },
      risk_phrases: { high: "उच्च जोखिम: यह धोखाधड़ी हो सकती है", medium: "संदिग्ध: सावधान रहें", low: "कम जोखिम: कोई बड़ा खतरा नहीं दिखा" },
    },
    kn: {
      sos_btn: "ಈಗಾಗಲೇ ಕ್ಲಿಕ್ ಅಥವಾ ಪಾವತಿ ಮಾಡಿದ್ದೀರಾ?",
      hero_eyebrow: "ಶಾಂತ ಪರಿಶೀಲನೆ • ಸರಳ ಕನ್ನಡ",
      hero_head_before: "ಈ ಕರೆ ",
      hero_head_em: "ಮೋಸವೇ",
      hero_head_after: "?",
      hero_subtitle: "ಕ್ಲಿಕ್ ಮಾಡುವ, ಹಣ ಕಳುಹಿಸುವ ಅಥವಾ OTP ಹೇಳುವ ಮೊದಲು 10 ಸೆಕೆಂಡ್ ನಿಲ್ಲಿ. ಅನುಮಾನಾಸ್ಪದ SMS, WhatsApp ಸಂದೇಶ ಅಥವಾ ಕರೆಯ ವಿವರವನ್ನು ಇಲ್ಲಿ ಅಂಟಿಸಿ.",
      examples_heading: "ಉದಾಹರಣೆ ಸಂದೇಶಗಳು (ಪರೀಕ್ಷಿಸಲು ಒತ್ತಿರಿ):",
      card_bank_label: "ಬ್ಯಾಂಕ್ SMS",
      card_bank_excerpt: "“2 ಗಂಟೆಯಲ್ಲಿ ಖಾತೆ ಬ್ಲಾಕ್ ಆಗುತ್ತದೆ. ಲಿಂಕ್ ಒತ್ತಿ PIN ಮತ್ತು OTP ನಮೂದಿಸಿ.”",
      card_police_label: "ಪೊಲೀಸ್ ಕರೆ",
      card_police_excerpt: "“ಕಸ್ಟಮ್ಸ್‌ನಲ್ಲಿ ಪಾರ್ಸೆಲ್ ಸಿಕ್ಕಿದೆ. ನೀವು ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್‌ನಲ್ಲಿ ಇದ್ದೀರಿ. ಯಾರಿಗೂ ಹೇಳಬೇಡಿ.”",
      card_parcel_label: "ಪಾರ್ಸೆಲ್ SMS",
      card_parcel_excerpt: "“ಕೊರಿಯರ್ ತಡೆಹಿಡಿಯಲಾಗಿದೆ. 30 ನಿಮಿಷದಲ್ಲಿ Rs. 499 ಶುಲ್ಕ ಪಾವತಿಸಿ.”",
      card_job_label: "ಉದ್ಯೋಗ ಆಫರ್",
      card_job_excerpt: "“ಸಂದರ್ಶನವಿಲ್ಲದೆ ಆಯ್ಕೆ. ದೃಢೀಕರಿಸಲು UPI ಮೂಲಕ Rs. 1,499 ಪಾವತಿಸಿ.”",
      tab_check: "ಸಂದೇಶ ಪರಿಶೀಲಿಸಿ",
      tab_practice: "ಅಭ್ಯಾಸ ಮಾಡಿ",
      tab_radar: "ಸ್ಕ್ಯಾಮ್ ರೇಡಾರ್",
      do_this_now: "ಈಗ ಇದನ್ನು ಮಾಡಿ",
      exact_words_heading: "ಕಂಡುಬಂದ ಒತ್ತಡದ ಪದಗಳು",
      exact_words_note: "ಹೈಲೈಟ್ ಮಾಡಿದ ಪದಗಳು ಭಯ, ತುರ್ತು ಅಥವಾ ಮೋಸದ ತಂತ್ರವನ್ನು ತೋರಿಸುತ್ತವೆ.",
      tactics_found_heading: "ಪತ್ತೆಯಾದ ತಂತ್ರಗಳು",
      safe_reply_heading: "ಸುರಕ್ಷಿತ ಉತ್ತರ",
      copy_reply_btn: "ಉತ್ತರ ನಕಲಿಸಿ",
      family_check_heading: "ಕುಟುಂಬದವರೊಂದಿಗೆ ಹಂಚಿಕೊಳ್ಳಿ",
      copy_family_btn: "ಕುಟುಂಬಕ್ಕಾಗಿ ನಕಲಿಸಿ",
      feedback_prompt: "ಈ ಮಾಹಿತಿ ಸ್ಪಷ್ಟವಾಗಿತ್ತೇ?",
      fb_yes: "ಹೌದು, ಸ್ಪಷ್ಟವಾಗಿದೆ",
      fb_no: "ಇನ್ನೂ ಅನುಮಾನವಿದೆ",
      fb_thanks: "ಧನ್ಯವಾದಗಳು. ನಿಮ್ಮ ಅಭಿಪ್ರಾಯ ಉಳಿಸಲಾಗಿದೆ.",
      input_title: "ಸಂದೇಶ ಅಥವಾ ಕರೆಯ ಮಾತನ್ನು ಇಲ್ಲಿ ಅಂಟಿಸಿ",
      input_note: "ಯಾವುದೇ ಮಾಹಿತಿಯನ್ನು ಸಾರ್ವಜನಿಕವಾಗಿ ಹಂಚಿಕೊಳ್ಳಲಾಗುವುದಿಲ್ಲ.",
      try_safe_btn: "ಸುರಕ್ಷಿತ ಸಂದೇಶ ಪರೀಕ್ಷಿಸಿ",
      label_channel: "ಇದು ಎಲ್ಲಿಂದ ಬಂದಿದೆ?",
      label_audience: "ಯಾರು ಪರಿಶೀಲಿಸುತ್ತಿದ್ದಾರೆ?",
      label_message: "ಸಂದೇಶ ಪಠ್ಯ",
      message_placeholder: "SMS, WhatsApp ಸಂದೇಶ ಅಥವಾ ಕರೆ ಮಾಡಿದವರು ಹೇಳಿದ್ದನ್ನು ಇಲ್ಲಿ ಬರೆಯಿರಿ...",
      check_btn: "ಸಂದೇಶ ಪರಿಶೀಲಿಸಿ",
      checking_btn: "ಪರಿಶೀಲಿಸಲಾಗುತ್ತಿದೆ...",
      clear_btn: "ತೆರವುಗೊಳಿಸಿ",
      recent_checks_heading: "ಇತ್ತೀಚಿನ ಪರಿಶೀಲನೆಗಳು",
      recent_checks_scroll: "ನೋಡಲು ಪಕ್ಕಕ್ಕೆ ಸ್ಕ್ರಾಲ್ ಮಾಡಿ",
      sos_modal_title: "ಈಗಾಗಲೇ ಕ್ಲಿಕ್ ಅಥವಾ ಹಣ ಪಾವತಿಸಿದ್ದೀರಾ?",
      close_btn: "ಮುಚ್ಚಿ",
      sos_modal_intro: "ಗಾಬರಿಯಾಗಬೇಡಿ, ತಕ್ಷಣ ಈ ಕ್ರಮಗಳನ್ನು ಅನುಸರಿಸಿ:",
      sos_step_1: "ಬ್ಯಾಂಕ್ ಕಾರ್ಡ್ ಮತ್ತು UPI ತಕ್ಷಣ ಬ್ಲಾಕ್ ಮಾಡಿ: ಕಾರ್ಡ್ ಹಿಂಭಾಗದಲ್ಲಿರುವ 24x7 ಸಂಖ್ಯೆಗೆ ಕರೆ ಮಾಡಿ.",
      sos_step_2: "1930 ಗೆ ಕರೆ ಮಾಡಿ (ಸೈಬರ್ ಅಪರಾಧ ಸಹಾಯವಾಣಿ) ಅಥವಾ cybercrime.gov.in ನಲ್ಲಿ ದೂರು ನೀಡಿ.",
      sos_step_3: "AnyDesk ಅಥವಾ TeamViewer ಆ್ಯಪ್ ಇದ್ದರೆ ತಕ್ಷಣ ಇಂಟರ್ನೆಟ್ ಆಫ್ ಮಾಡಿ ಅಳಿಸಿ.",
      sos_step_4: "ಬೇರೆ ಸುರಕ್ಷಿತ ಫೋನ್‌ನಿಂದ ಪಾಸ್‌ವರ್ಡ್ ಮತ್ತು PIN ಬದಲಾಯಿಸಿ.",
      sos_step_5: "ತಕ್ಷಣ ಕುಟುಂಬದ ನಂಬಿಕಸ್ಥ ಸದಸ್ಯರಿಗೆ ತಿಳಿಸಿ.",
      sos_done_btn: "ಅರ್ಥವಾಯಿತು — ಮುಚ್ಚಿ",
      helpline_btn: "1930 ಗೆ ಕರೆ ಮಾಡಿ (ಸೈಬರ್ ವಂಚನೆ ಸಹಾಯವಾಣಿ, ಭಾರತ)",
      footer_reminder: "ನೆನಪಿಡಿ: ನಿಜವಾದ ಬ್ಯಾಂಕುಗಳು ಮತ್ತು ಪೊಲೀಸರು ಎಂದಿಗೂ OTP, PIN ಅಥವಾ CVV ಕೇಳುವುದಿಲ್ಲ, ಮತ್ತು “ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್” ಎಂಬುದಿಲ್ಲ.",
      footer_disclaimer: "Unhook ಅನುಮಾನಾಸ್ಪದ ಸಂದೇಶಗಳನ್ನು ಗುರುತಿಸಲು ಸಹಾಯ ಮಾಡುತ್ತದೆ. ಹಣದ ವಿಷಯವನ್ನು ಯಾವಾಗಲೂ ಬ್ಯಾಂಕ್ ಅಥವಾ ಕುಟುಂಬದೊಂದಿಗೆ ಖಚಿತಪಡಿಸಿಕೊಳ್ಳಿ.",
      listen_btn: "ಫಲಿತಾಂಶ ಕೇಳಿ",
      stop_audio_btn: "ಧ್ವನಿ ನಿಲ್ಲಿಸಿ",
      login_btn: "ಲಾಗ್ ಇನ್",
      logout_btn: "ಲಾಗ್ ಔಟ್",
      history_login_prompt: "ನಿಮ್ಮ ಹಿಂದಿನ ಪರಿಶೀಲನೆಗಳನ್ನು ನೋಡಲು ಲಾಗ್ ಇನ್ ಮಾಡಿ",
      risk_labels: { high: "ಅಪಾಯ ಹೆಚ್ಚು (HIGH RISK)", medium: "ಅನುಮಾನಾಸ್ಪದ (SUSPICIOUS)", low: "ಸುರಕ್ಷಿತ (LOW RISK)" },
      risk_phrases: { high: "ಹೆಚ್ಚಿನ ಅಪಾಯ: ಇದು ಮೋಸದ ಜಾಲವಿರಬಹುದು", medium: "ಅನುಮಾನಾಸ್ಪದ: ಎಚ್ಚರಿಕೆಯಿಂದಿರಿ", low: "ಕಡಿಮೆ ಅಪಾಯ: ಸ್ಪಷ್ಟ ಮೋಸ ಕಂಡುಬಂದಿಲ್ಲ" },
    },
    ta: {
      sos_btn: "ஏற்கனவே கிளிக் அல்லது பணம் அனுப்பிவிட்டீர்களா?",
      hero_eyebrow: "அமைதியான சோதனை • எளிய தமிழ்",
      hero_head_before: "இந்த அழைப்பு ",
      hero_head_em: "மோசடியா",
      hero_head_after: "?",
      hero_subtitle: "கிளிக் செய்வதற்கு, பணம் அனுப்புவதற்கு அல்லது OTP சொல்வதற்கு முன் 10 வினாடி நிறுத்துங்கள். சந்தேகமான SMS, WhatsApp செய்தி அல்லது அழைப்பை இங்கே ஒட்டுங்கள்.",
      examples_heading: "உதாரண செய்திகள் (சோதிக்க தட்டவும்):",
      card_bank_label: "வங்கி SMS",
      card_bank_excerpt: "“2 மணி நேரத்தில் கணக்கு முடக்கப்படும். லிங்கை கிளிக் செய்து PIN மற்றும் OTP இடவும்.”",
      card_police_label: "போலீஸ் அழைப்பு",
      card_police_excerpt: "“கஸ்டம்ஸில் பார்சல் பிடிபட்டது. நீங்கள் டிஜிட்டல் அரெஸ்டில் உள்ளீர்கள்.”",
      card_parcel_label: "பார்சல் SMS",
      card_parcel_excerpt: "“கூரியர் நிறுத்தப்பட்டுள்ளது. 30 நிமிடத்தில் Rs. 499 செலுத்தவும்.”",
      card_job_label: "வேலை வாய்ப்பு",
      card_job_excerpt: "“நேர்காணல் இன்றி தேர்வு. UPI மூலம் Rs. 1,499 கட்டணம் செலுத்தவும்.”",
      tab_check: "செய்தியை சோதி",
      tab_practice: "பயிற்சி செய்",
      tab_radar: "மோசடி ரேடார்",
      do_this_now: "இப்போது இதை செய்யுங்கள்",
      exact_words_heading: "கண்டறியப்பட்ட அழுத்த வார்த்தைகள்",
      exact_words_note: "அவசரம், பயம் அல்லது மோசடி தூண்டலை காட்டும் வார்த்தைகள்.",
      tactics_found_heading: "கண்டறியப்பட்ட தந்திரங்கள்",
      safe_reply_heading: "பாதுகாப்பான பதில்",
      copy_reply_btn: "பதிலை நகலெடு",
      family_check_heading: "குடும்பத்தாரிடம் சரிபார்க்கவும்",
      copy_family_btn: "குடும்பத்திற்கு நகலெடு",
      feedback_prompt: "இந்த தகவல் தெளிவாக இருந்ததா?",
      fb_yes: "ஆம், தெளிவாக உள்ளது",
      fb_no: "இன்னும் சந்தேகம்",
      fb_thanks: "நன்றி. உங்கள் கருத்து சேமிக்கப்பட்டது.",
      input_title: "செய்தி அல்லது அழைப்பாளர் கூறியதை ஒட்டுங்கள்",
      input_note: "எதுவும் பொதுவில் பகிரப்படாது.",
      try_safe_btn: "பாதுகாப்பான செய்தி சோதி",
      label_channel: "இது எங்கிருந்து வந்தது?",
      label_audience: "யார் சோதிக்கிறார்கள்?",
      label_message: "செய்தி உரை",
      message_placeholder: "SMS, WhatsApp செய்தி அல்லது அழைப்பில் கூறியதை இங்கே எழுதுங்கள்...",
      check_btn: "செய்தியை சோதி",
      checking_btn: "சோதிக்கிறது...",
      clear_btn: "அழி",
      recent_checks_heading: "சமீபத்திய சோதனைகள்",
      recent_checks_scroll: "பார்க்க பக்கவாட்டில் நகர்த்தவும்",
      sos_modal_title: "ஏற்கனவே கிளிக் அல்லது பணம் அனுப்பிவிட்டீர்களா?",
      close_btn: "மூடு",
      sos_modal_intro: "பதறாமல் உடனே இந்த படிகளை செய்யுங்கள்:",
      sos_step_1: "வங்கி கார்டு & UPI உடனே முடக்குங்கள்: கார்டின் பின்புறம் உள்ள 24x7 எண்ணுக்கு அழைக்கவும்.",
      sos_step_2: "1930 எண்ணை அழைக்கவும் (சைபர் மோசடி உதவி எண்) அல்லது cybercrime.gov.in-ல் புகார் அளிக்கவும்.",
      sos_step_3: "AnyDesk / TeamViewer போன்ற செயலிகள் இருந்தால் இணையத்தை அணைத்து நீக்கவும்.",
      sos_step_4: "வேறு பாதுகாப்பான சாதனத்தில் கடவுச்சொல் மற்றும் PIN-ஐ மாற்றவும்.",
      sos_step_5: "உடனே நம்பகமான குடும்ப உறுப்பினரிடம் சொல்லுங்கள்.",
      sos_done_btn: "புரிந்தது — மூடு",
      helpline_btn: "1930 அழைக்கவும் (சைபர் மோசடி உதவி எண், இந்தியா)",
      footer_reminder: "நினைவில் கொள்ளுங்கள்: உண்மையான வங்கிகளும் போலீஸும் எப்போதும் OTP, PIN அல்லது CVV கேட்க மாட்டார்கள்; “டிஜிட்டல் அரெஸ்ட்” என்ற ஒன்றே இல்லை.",
      footer_disclaimer: "Unhook சந்தேகமான செய்திகளை அடையாளம் காண உதவுகிறது. பணம் தொடர்பான கோரிக்கைகளை எப்போதும் உங்கள் வங்கியில் உறுதிப்படுத்தவும்.",
      listen_btn: "முடிவை கேளுங்கள்",
      stop_audio_btn: "ஒலியை நிறுத்து",
      login_btn: "உள்நுழை",
      logout_btn: "வெளியேறு",
      history_login_prompt: "உங்கள் முந்தைய சோதனைகளைப் பார்க்க உள்நுழையவும்",
      risk_labels: { high: "அதிக ஆபத்து (HIGH RISK)", medium: "சந்தேகம் (SUSPICIOUS)", low: "பாதுகாப்பு (LOW RISK)" },
      risk_phrases: { high: "அதிக ஆபத்து: இது மோசடியாக இருக்கலாம்", medium: "சந்தேகத்திற்குரியது: கவனமாக இருங்கள்", low: "குறைந்த ஆபத்து: தெளிவான மோசடி இல்லை" },
    },
    te: {
      sos_btn: "ఇప్పటికే క్లిక్ లేదా చెల్లింపు చేశారా?",
      hero_eyebrow: "ప్రశాంతమైన తనిఖీ • సులభ తెలుగు",
      hero_head_before: "ఈ కాల్ ",
      hero_head_em: "మోసమా",
      hero_head_after: "?",
      hero_subtitle: "క్లిక్ చేసే, డబ్బు పంపే లేదా OTP చెప్పే ముందు 10 సెకన్లు ఆగండి. అనుమానాస్పద SMS, WhatsApp సందేశం లేదా కాలర్ చెప్పిన మాటలను ఇక్కడ పేస్ట్ చేయండి.",
      examples_heading: "ఉదాహరణ సందేశాలు (పరీక్షించడానికి నొక్కండి):",
      card_bank_label: "బ్యాంక్ SMS",
      card_bank_excerpt: "“2 గంటల్లో ఖాతా బ్లాక్ అవుతుంది. లింక్ నొక్కి PIN, OTP నమోదు చేయండి.”",
      card_police_label: "పోలీసు కాల్",
      card_police_excerpt: "“కస్టమ్స్‌లో పార్సెల్ పట్టుబడింది. మీరు డిజిటల్ అరెస్ట్‌లో ఉన్నారు.”",
      card_parcel_label: "పార్సెల్ SMS",
      card_parcel_excerpt: "“కొరియర్ ఆగిపోయింది. 30 నిమిషాల్లో Rs. 499 రుసుము చెల్లించండి.”",
      card_job_label: "ఉద్యోగ ఆఫర్",
      card_job_excerpt: "“ఇంటర్వ్యూ లేకుండా ఎంపిక. UPI ద్వారా Rs. 1,499 చెల్లించండి.”",
      tab_check: "సందేశం తనిఖీ చేయి",
      tab_practice: "అభ్యాసం చేయండి",
      tab_radar: "స్కామ్ రాడార్",
      do_this_now: "ఇప్పుడే ఇది చేయండి",
      exact_words_heading: "గుర్తించిన ఒత్తిడి పదాలు",
      exact_words_note: "హైలైట్ చేసిన పదాలు భయం, తొందర లేదా మోసాన్ని చూపుతాయి.",
      tactics_found_heading: "కనిపించిన మోసపూరిత ఎత్తులు",
      safe_reply_heading: "సురక్షితమైన సమాధానం",
      copy_reply_btn: "సమాధానం కాపీ చేయి",
      family_check_heading: "కుటుంబ సభ్యుడిని అడగండి",
      copy_family_btn: "కుటుంబం కోసం కాపీ చేయి",
      feedback_prompt: "ఈ సమాచారం స్పష్టంగా ఉందా?",
      fb_yes: "అవును, స్పష్టంగా ఉంది",
      fb_no: "ఇంకా సందేహంగా ఉంది",
      fb_thanks: "ధన్యవాదాలు. మీ అభిప్రాయం సేవ్ అయింది.",
      input_title: "సందేశం లేదా కాలర్ చెప్పినది ఇక్కడ పేస్ట్ చేయండి",
      input_note: "ఏదీ బహిరంగంగా షేర్ చేయబడదు.",
      try_safe_btn: "సురక్షిత సందేశం ప్రయత్నించు",
      label_channel: "ఇది ఎక్కడి నుండి వచ్చింది?",
      label_audience: "ఎవరు తనిఖీ చేస్తున్నారు?",
      label_message: "సందేశం",
      message_placeholder: "SMS, WhatsApp సందేశం లేదా కాలర్ చెప్పిన విషయాన్ని ఇక్కడ రాయండి...",
      check_btn: "సందేశం తనిఖీ చేయి",
      checking_btn: "తనిఖీ చేస్తోంది...",
      clear_btn: "క్లియర్",
      recent_checks_heading: "ఇటీవలి తనిఖీలు",
      recent_checks_scroll: "చూడటానికి పక్కకు స్క్రోల్ చేయండి",
      sos_modal_title: "ఇప్పటికే క్లిక్ లేదా చెల్లింపు చేశారా?",
      close_btn: "మూసివేయి",
      sos_modal_intro: "కంగారు పడకుండా వెంటనే ఈ చర్యలు తీసుకోండి:",
      sos_step_1: "బ్యాంక్ కార్డ్ మరియు UPI వెంటనే బ్లాక్ చేయండి: కార్డ్ వెనుక ఉన్న 24x7 నంబర్‌కు కాల్ చేయండి.",
      sos_step_2: "1930 కు కాల్ చేయండి (సైబర్ మోసం హెల్ప్‌లైన్) లేదా cybercrime.gov.in లో ఫిర్యాదు చేయండి.",
      sos_step_3: "AnyDesk లేదా TeamViewer యాప్ ఉంటే ఇంటర్నెట్ ఆఫ్ చేసి వెంటనే తొలగించండి.",
      sos_step_4: "మరో సురక్షిత ఫోన్ నుండి పాస్‌వర్డ్‌లు మరియు PIN మార్చండి.",
      sos_step_5: "వెంటనే కుటుంబ సభ్యులకు చెప్పండి.",
      sos_done_btn: "అర్థమైంది — మూసివేయి",
      helpline_btn: "1930 కు కాల్ చేయండి (సైబర్ ఫ్రాడ్ హెల్ప్‌లైన్, ఇండియా)",
      footer_reminder: "గుర్తుంచుకోండి: అసలు బ్యాంకులు మరియు పోలీసులు ఎప్పుడూ OTP, PIN లేదా CVV అడగరు, మరియు “డిజిటల్ అరెస్ట్” అనేది ఉండదు.",
      footer_disclaimer: "Unhook అనుమానాస్పద సందేశాలను గుర్తించడంలో సహాయపడుతుంది. డబ్బు విషయాలను ఎప్పుడూ మీ బ్యాంక్ లేదా కుటుంబంతో నిర్ధారించుకోండి.",
      listen_btn: "ఫలితం వినండి",
      stop_audio_btn: "ఆడియో ఆపండి",
      login_btn: "లాగ్ ఇన్",
      logout_btn: "లాగ్ అవుట్",
      history_login_prompt: "మీ పాత తనిఖీలను చూడటానికి లాగ్ ఇన్ చేయండి",
      risk_labels: { high: "అధిక ప్రమాదం (HIGH RISK)", medium: "అనుమానాస్పదం (SUSPICIOUS)", low: "తక్కువ ప్రమాదం (LOW RISK)" },
      risk_phrases: { high: "అధిక ప్రమాదం: ఇది మోసం కావచ్చు", medium: "అనుమానాస్పదం: జాగ్రత్తగా ఉండండి", low: "తక్కువ ప్రమాదం: స్పష్టమైన మోసం లేదు" },
    },
  };

  let currentLang = "en";
  try {
    const savedLang = window.localStorage.getItem("fraud_shield_lang");
    if (savedLang && TRANSLATIONS[savedLang]) {
      currentLang = savedLang;
    }
  } catch (_err) {
    // Ignore storage restriction
  }

  // DOM References
  const tabButtons = document.querySelectorAll(".nav-tab");
  const tabPanels = document.querySelectorAll(".tab-panel");
  const languageSelect = document.getElementById("language-select");
  const authLoginLink = document.getElementById("auth-login-link");
  const authUserControls = document.getElementById("auth-user-controls");
  const authGreeting = document.getElementById("auth-greeting");
  const authLogoutBtn = document.getElementById("auth-logout-btn");
  const heroHeadline = document.getElementById("hero-headline");
  const sosModal = document.getElementById("sos-modal");
  const sosOpenBtn = document.getElementById("sos-open-btn");
  const sosCloseBtn = document.getElementById("sos-close-btn");
  const sosDoneBtn = document.getElementById("sos-done-btn");

  const analyzeForm = document.getElementById("analyze-form");
  const channelSelect = document.getElementById("channel-select");
  const audienceSelect = document.getElementById("audience-select");
  const messageInput = document.getElementById("message-input");
  const analyzeBtn = document.getElementById("analyze-btn");
  const clearBtn = document.getElementById("clear-btn");
  const engineStatus = document.getElementById("engine-status");
  const analyzeError = document.getElementById("analyze-error");

  const resultSection = document.getElementById("result-section");
  const verdictBanner = document.getElementById("verdict-banner");
  const riskBadge = document.getElementById("risk-badge");
  const scamTypePill = document.getElementById("scam-type-pill");
  const sourcePill = document.getElementById("source-pill");
  const verdictTitle = document.getElementById("verdict-title");
  const scoreBarFill = document.getElementById("score-bar-fill");
  const scoreBarLabel = document.getElementById("score-bar-label");
  const scoreMeter = document.querySelector(".score-meter");
  const verdictSummary = document.getElementById("verdict-summary");
  const hookWarningBox = document.getElementById("hook-warning-box");
  const doThisBox = document.getElementById("do-this-box");
  const highlightedMessage = document.getElementById("highlighted-message");
  const actionStepsList = document.getElementById("action-steps-list");
  const hooksCards = document.getElementById("hooks-cards");
  const safeReplyText = document.getElementById("safe-reply-text");
  const familyShareText = document.getElementById("family-share-text");
  const copyReplyBtn = document.getElementById("copy-reply-btn");
  const copyFamilyBtn = document.getElementById("copy-family-btn");
  const speakBtn = document.getElementById("speak-btn");
  const fbYesBtn = document.getElementById("fb-yes");
  const fbNoBtn = document.getElementById("fb-no");
  const fbThanks = document.getElementById("fb-thanks");

  // Practice DOM
  const practiceScoreLabel = document.getElementById("practice-score-label");
  const filterChips = document.querySelectorAll(".filter-chip");
  const practiceTitle = document.getElementById("practice-title");
  const practiceChannel = document.getElementById("practice-channel");
  const practiceCounter = document.getElementById("practice-counter");
  const practiceMessage = document.getElementById("practice-message");
  const practiceHookOptions = document.getElementById("practice-hook-options");
  const guessScamBtn = document.getElementById("guess-scam-btn");
  const guessSafeBtn = document.getElementById("guess-safe-btn");
  const nextScenarioBtn = document.getElementById("next-scenario-btn");
  const practiceFeedback = document.getElementById("practice-feedback");

  // Radar DOM
  const statTotal = document.getElementById("stat-total");
  const statFlagged = document.getElementById("stat-flagged");
  const statPractice = document.getElementById("stat-practice");
  const topHooksBars = document.getElementById("top-hooks-bars");
  const historyList = document.getElementById("history-list");
  const refreshRadarBtn = document.getElementById("refresh-radar-btn");

  let latestAnalysis = null;
  let currentUser = null;
  let practiceScenarios = [];
  let currentScenarioIndex = 0;

  function renderAuthHeader(user) {
    currentUser = user;
    if (!authLoginLink || !authUserControls || !authGreeting) return;
    if (user) {
      authLoginLink.classList.add("hidden");
      authUserControls.classList.remove("hidden");
      authGreeting.textContent = "Hi, " + (user.name || user.email);
    } else {
      authUserControls.classList.add("hidden");
      authGreeting.textContent = "";
      authLoginLink.classList.remove("hidden");
    }
  }

  async function loadAuthStatus() {
    try {
      const res = await fetch("/api/auth/me", { credentials: "same-origin" });
      if (res.ok) {
        const user = await res.json();
        renderAuthHeader(user);
      } else {
        renderAuthHeader(null);
      }
    } catch (_err) {
      renderAuthHeader(null);
    }
  }

  if (authLogoutBtn) {
    authLogoutBtn.addEventListener("click", async () => {
      authLogoutBtn.disabled = true;
      try {
        await fetch("/api/auth/logout", {
          method: "POST",
          credentials: "same-origin",
        });
      } finally {
        authLogoutBtn.disabled = false;
        renderAuthHeader(null);
        loadRadarAndHistory();
      }
    });
  }

  function t(key) {
    const dict = TRANSLATIONS[currentLang] || TRANSLATIONS.en;
    return dict[key] !== undefined ? dict[key] : TRANSLATIONS.en[key] || "";
  }

  function applyLanguage(lang) {
    currentLang = TRANSLATIONS[lang] ? lang : "en";
    document.documentElement.lang = currentLang;
    if (languageSelect && languageSelect.value !== currentLang) {
      languageSelect.value = currentLang;
    }

    try {
      window.localStorage.setItem("fraud_shield_lang", currentLang);
    } catch (_err) {
      // Ignore storage restriction
    }

    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (!key) return;
      const value = t(key);
      if (value) {
        el.textContent = value;
      }
    });

    if (heroHeadline) {
      heroHeadline.textContent = "";
      heroHeadline.appendChild(document.createTextNode(t("hero_head_before")));
      const em = document.createElement("em");
      em.textContent = t("hero_head_em");
      heroHeadline.appendChild(em);
      heroHeadline.appendChild(document.createTextNode(t("hero_head_after")));
    }

    if (messageInput) {
      messageInput.placeholder = t("message_placeholder");
    }

    if (latestAnalysis && !resultSection.classList.contains("hidden")) {
      const dict = TRANSLATIONS[currentLang] || TRANSLATIONS.en;
      riskBadge.textContent = dict.risk_labels[latestAnalysis.risk_level] || "CHECKED";
      verdictTitle.textContent = dict.risk_phrases[latestAnalysis.risk_level] || latestAnalysis.verdict_title;
    }

    stopSpeech();
  }

  if (languageSelect) {
    languageSelect.addEventListener("change", () => {
      applyLanguage(languageSelect.value);
    });
  }

  function formatCheckTime(isoString) {
    if (!isoString) return "Just now";
    const parsed = new Date(isoString);
    if (Number.isNaN(parsed.getTime())) return "Recent";
    return parsed.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  }

  function stopSpeech() {
    if ("speechSynthesis" in window) {
      window.speechSynthesis.cancel();
    }
    speakBtn.textContent = t("listen_btn");
  }

  function renderHighlightedMessage(container, originalText, spans) {
    container.textContent = "";
    if (!spans || spans.length === 0) {
      container.textContent = originalText;
      return;
    }

    const sorted = [...spans].sort((a, b) => a.start - b.start);
    let cursor = 0;

    sorted.forEach((span) => {
      if (span.start < cursor || span.start >= originalText.length) {
        return;
      }
      if (span.start > cursor) {
        container.appendChild(document.createTextNode(originalText.slice(cursor, span.start)));
      }
      const mark = document.createElement("span");
      mark.className = "hook-mark hook-mark-" + span.severity;
      mark.title = span.category_name;
      mark.textContent = originalText.slice(span.start, span.end);
      container.appendChild(mark);
      cursor = span.end;
    });

    if (cursor < originalText.length) {
      container.appendChild(document.createTextNode(originalText.slice(cursor)));
    }
  }

  async function copyText(button, text, defaultLabel) {
    try {
      await navigator.clipboard.writeText(text);
      button.textContent = "Copied!";
      setTimeout(() => {
        button.textContent = defaultLabel;
      }, 1800);
    } catch (_err) {
      button.textContent = "Select and copy manually";
    }
  }

  // Navigation Tabs
  function switchTab(target) {
    tabButtons.forEach((b) => {
      const active = b.getAttribute("data-tab") === target;
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", active ? "true" : "false");
    });

    tabPanels.forEach((panel) => {
      panel.classList.toggle("hidden", panel.id !== "tab-" + target);
    });

    if (target === "practice" && practiceScenarios.length === 0) {
      loadPracticeScenarios("all");
    }
    if (target === "radar") {
      loadRadarAndHistory();
    }
  }

  tabButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      switchTab(btn.getAttribute("data-tab"));
    });
  });

  // SOS Modal
  function openSosModal() {
    sosModal.classList.remove("hidden");
  }
  function closeSosModal() {
    sosModal.classList.add("hidden");
  }
  sosOpenBtn.addEventListener("click", openSosModal);
  sosCloseBtn.addEventListener("click", closeSosModal);
  sosDoneBtn.addEventListener("click", closeSosModal);
  sosModal.addEventListener("click", (event) => {
    if (event.target === sosModal) {
      closeSosModal();
    }
  });

  // Sample Cards & Sample Button
  document.querySelectorAll(".sample-pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      const key = pill.getAttribute("data-sample");
      const sample = SAMPLE_MESSAGES[key];
      if (!sample) return;
      switchTab("check");
      channelSelect.value = sample.channel;
      audienceSelect.value = sample.audience;
      messageInput.value = sample.message;
      analyzeError.classList.add("hidden");
      messageInput.focus();
    });
  });

  clearBtn.addEventListener("click", () => {
    messageInput.value = "";
    analyzeError.classList.add("hidden");
    resultSection.classList.add("hidden");
    stopSpeech();
    messageInput.focus();
  });

  // Health check on load
  async function loadHealth() {
    try {
      const res = await fetch("/api/health");
      if (!res.ok) throw new Error("Health check failed");
      const data = await res.json();
      engineStatus.textContent = data.gemini_configured
        ? "Protected by Hook Rules + Gemini AI (" + data.gemini_model + ")"
        : "Protected by Offline Hook Engine (no API key needed)";
    } catch (_err) {
      engineStatus.textContent = "Protected by Local Hook Engine";
    }
  }

  // Render Analysis Result
  function renderAnalysis(data, originalMessage) {
    latestAnalysis = data;
    stopSpeech();

    const dict = TRANSLATIONS[currentLang] || TRANSLATIONS.en;
    const riskLabel = dict.risk_labels[data.risk_level] || VERDICT_LABEL_BY_RISK[data.risk_level] || "CHECKED";
    const verdictPhrase = dict.risk_phrases[data.risk_level] || VERDICT_PHRASE_BY_RISK[data.risk_level] || data.verdict_title;

    verdictBanner.className = "verdict-banner risk-" + data.risk_level;
    riskBadge.textContent = riskLabel;
    scamTypePill.textContent = data.scam_type;
    sourcePill.textContent =
      data.analysis_source === "gemini_hybrid" ? "Gemini AI + Hook Rules" : "Hook Rules Engine";

    verdictTitle.textContent = verdictPhrase;
    verdictSummary.textContent = data.verdict_summary;
    hookWarningBox.textContent = data.hook_stage_warning;

    if (doThisBox) {
      doThisBox.className = "do-this-box risk-tint-" + data.risk_level;
    }

    if (scoreBarLabel && scoreBarFill) {
      scoreBarLabel.textContent = data.risk_score + " / 100";
      scoreBarFill.style.width = "0%";
      if (scoreMeter) {
        scoreMeter.setAttribute("aria-valuenow", String(data.risk_score));
      }
      window.requestAnimationFrame(() => {
        window.requestAnimationFrame(() => {
          scoreBarFill.style.width = data.risk_score + "%";
        });
      });
    }

    renderHighlightedMessage(highlightedMessage, originalMessage, data.highlight_spans);

    actionStepsList.textContent = "";
    data.action_steps.forEach((step) => {
      const li = document.createElement("li");
      li.textContent = step;
      actionStepsList.appendChild(li);
    });

    hooksCards.textContent = "";
    if (!data.hooks_detected || data.hooks_detected.length === 0) {
      const empty = document.createElement("p");
      empty.className = "card-note";
      empty.textContent = "No pressure, threat, secrecy, or credential hooks were spotted in this message.";
      hooksCards.appendChild(empty);
    } else {
      data.hooks_detected.forEach((hook) => {
        const card = document.createElement("div");
        card.className = "hook-detail-card";

        const title = document.createElement("div");
        title.className = "hook-detail-title";
        title.textContent = hook.category_name;
        card.appendChild(title);

        const exp = document.createElement("p");
        exp.textContent = hook.plain_explanation;
        card.appendChild(exp);

        if (hook.matched_phrases && hook.matched_phrases.length > 0) {
          const chips = document.createElement("div");
          chips.className = "hook-phrases";
          hook.matched_phrases.forEach((p) => {
            const chip = document.createElement("span");
            chip.className = "phrase-chip";
            chip.textContent = '"' + p + '"';
            chips.appendChild(chip);
          });
          card.appendChild(chips);
        }

        hooksCards.appendChild(card);
      });
    }

    safeReplyText.textContent = data.safe_reply_script;
    familyShareText.textContent = data.family_share_text;
    fbThanks.classList.add("hidden");
    fbYesBtn.disabled = false;
    fbNoBtn.disabled = false;

    resultSection.classList.remove("hidden");
    resultSection.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  analyzeForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const message = messageInput.value.trim();
    if (message.length < 3) {
      analyzeError.textContent = "Please paste or type at least a few words to check.";
      analyzeError.classList.remove("hidden");
      return;
    }

    analyzeError.classList.add("hidden");
    analyzeBtn.disabled = true;
    analyzeBtn.textContent = t("checking_btn");

    try {
      const res = await fetch("/api/analyze", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          message,
          channel: channelSelect.value,
          audience: audienceSelect.value,
        }),
      });
      if (!res.ok) {
        const errBody = await res.json().catch(() => ({}));
        throw new Error(errBody.detail || "Could not analyze message. Please try again.");
      }
      const data = await res.json();
      renderAnalysis(data, message);
      loadRadarAndHistory();
    } catch (err) {
      analyzeError.textContent = err.message || "Something went wrong. Please try again.";
      analyzeError.classList.remove("hidden");
    } finally {
      analyzeBtn.disabled = false;
      analyzeBtn.textContent = t("check_btn");
    }
  });

  // Speak Verdict via browser SpeechSynthesis
  speakBtn.addEventListener("click", () => {
    if (!latestAnalysis) return;
    if (!("speechSynthesis" in window)) {
      speakBtn.textContent = "Audio not supported";
      return;
    }
    if (window.speechSynthesis.speaking) {
      stopSpeech();
      return;
    }
    const dict = TRANSLATIONS[currentLang] || TRANSLATIONS.en;
    const phrase = dict.risk_phrases[latestAnalysis.risk_level] || latestAnalysis.verdict_title;
    const text =
      phrase +
      ". " +
      latestAnalysis.verdict_summary +
      " " +
      t("do_this_now") +
      ": " +
      latestAnalysis.action_steps.join(" ");
    const utterance = new SpeechSynthesisUtterance(text);
    utterance.lang = SPEECH_LANG_MAP[currentLang] || "en-IN";
    utterance.rate = 0.94;
    utterance.onend = () => {
      speakBtn.textContent = t("listen_btn");
    };
    speakBtn.textContent = t("stop_audio_btn");
    window.speechSynthesis.speak(utterance);
  });

  copyReplyBtn.addEventListener("click", () => {
    copyText(copyReplyBtn, safeReplyText.textContent, t("copy_reply_btn"));
  });

  copyFamilyBtn.addEventListener("click", () => {
    copyText(copyFamilyBtn, familyShareText.textContent, t("copy_family_btn"));
  });

  async function sendFeedback(helpful) {
    if (!latestAnalysis) return;
    fbYesBtn.disabled = true;
    fbNoBtn.disabled = true;
    try {
      await fetch("/api/analyses/" + latestAnalysis.analysis_id + "/feedback", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ helpful }),
      });
      fbThanks.classList.remove("hidden");
    } catch (_err) {
      fbYesBtn.disabled = false;
      fbNoBtn.disabled = false;
    }
  }
  fbYesBtn.addEventListener("click", () => sendFeedback(true));
  fbNoBtn.addEventListener("click", () => sendFeedback(false));

  // PRACTICE ARENA
  function renderPracticeHookCheckboxes() {
    practiceHookOptions.textContent = "";
    HOOK_OPTIONS.forEach((opt) => {
      const label = document.createElement("label");
      label.className = "hook-check-pill";
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.value = opt.id;
      label.appendChild(checkbox);
      label.appendChild(document.createTextNode(opt.label));
      practiceHookOptions.appendChild(label);
    });
  }

  function showCurrentScenario() {
    practiceFeedback.classList.add("hidden");
    document
      .querySelectorAll("#practice-hook-options input[type='checkbox']")
      .forEach((cb) => {
        cb.checked = false;
      });

    if (practiceScenarios.length === 0) {
      practiceTitle.textContent = "No scenarios found";
      practiceMessage.textContent = "Try selecting 'All' above.";
      return;
    }

    const sc = practiceScenarios[currentScenarioIndex];
    practiceTitle.textContent = sc.title;
    practiceChannel.textContent = sc.channel.toUpperCase();
    practiceCounter.textContent = currentScenarioIndex + 1 + " of " + practiceScenarios.length;
    practiceMessage.textContent = sc.message;
  }

  async function loadPracticeScenarios(persona) {
    try {
      const query = persona && persona !== "all" ? "?persona=" + encodeURIComponent(persona) : "";
      const res = await fetch("/api/practice" + query);
      if (!res.ok) throw new Error("Failed to load practice scenarios");
      practiceScenarios = await res.json();
      currentScenarioIndex = 0;
      showCurrentScenario();
    } catch (_err) {
      practiceTitle.textContent = "Could not load scenarios";
    }
  }

  filterChips.forEach((chip) => {
    chip.addEventListener("click", () => {
      filterChips.forEach((c) => c.classList.remove("active"));
      chip.classList.add("active");
      loadPracticeScenarios(chip.getAttribute("data-persona"));
    });
  });

  async function submitPracticeGuess(guessedIsScam) {
    if (practiceScenarios.length === 0) return;
    const sc = practiceScenarios[currentScenarioIndex];
    const selectedHooks = Array.from(
      document.querySelectorAll("#practice-hook-options input[type='checkbox']:checked")
    ).map((cb) => cb.value);

    try {
      const res = await fetch("/api/practice/submit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          scenario_id: sc.id,
          guessed_is_scam: guessedIsScam,
          selected_hooks: selectedHooks,
        }),
      });
      if (!res.ok) throw new Error("Could not submit practice answer");
      const data = await res.json();

      practiceScoreLabel.textContent = data.correct_attempts + " / " + data.total_attempts;
      practiceFeedback.className =
        "practice-feedback " + (data.correct_verdict ? "is-correct" : "is-wrong");
      practiceFeedback.textContent = "";

      const heading = document.createElement("strong");
      heading.textContent = data.correct_verdict
        ? "Well spotted. "
        : "Good try — let's review this one. ";
      practiceFeedback.appendChild(heading);

      const truth = document.createElement("p");
      truth.textContent = data.is_scam
        ? "Verdict: HIGH RISK — This is a scam hook."
        : "Verdict: LOW RISK — This is a safe, normal message.";
      practiceFeedback.appendChild(truth);

      const exp = document.createElement("p");
      exp.textContent = data.explanation;
      practiceFeedback.appendChild(exp);

      const tip = document.createElement("p");
      tip.textContent = "Safety rule: " + data.stop_tip;
      practiceFeedback.appendChild(tip);

      if (data.expected_hooks.length > 0) {
        const hookNames = data.expected_hooks
          .map((id) => {
            const found = HOOK_OPTIONS.find((o) => o.id === id);
            return found ? found.label : id;
          })
          .join(", ");
        const hooksLine = document.createElement("p");
        hooksLine.className = "card-note";
        hooksLine.textContent = "Hooks used here: " + hookNames;
        practiceFeedback.appendChild(hooksLine);
      }

      practiceFeedback.classList.remove("hidden");
    } catch (_err) {
      practiceFeedback.textContent = "Could not check answer right now.";
      practiceFeedback.classList.remove("hidden");
    }
  }

  guessScamBtn.addEventListener("click", () => submitPracticeGuess(true));
  guessSafeBtn.addEventListener("click", () => submitPracticeGuess(false));
  nextScenarioBtn.addEventListener("click", () => {
    if (practiceScenarios.length === 0) return;
    currentScenarioIndex = (currentScenarioIndex + 1) % practiceScenarios.length;
    showCurrentScenario();
  });

  // RADAR & HORIZONTAL RECENT CHECKS
  async function loadRadarAndHistory() {
    try {
      const [statsRes, historyRes] = await Promise.all([
        fetch("/api/stats", { credentials: "same-origin" }),
        fetch("/api/history?limit=12", { credentials: "same-origin" }),
      ]);
      if (statsRes.ok) {
        const stats = await statsRes.json();
        statTotal.textContent = String(stats.total_checks);
        statFlagged.textContent = String(stats.high_risk_count + stats.medium_risk_count);
        statPractice.textContent = stats.practice_correct + " / " + stats.practice_total;
        practiceScoreLabel.textContent = stats.practice_correct + " / " + stats.practice_total;

        topHooksBars.textContent = "";
        if (!stats.top_hooks || stats.top_hooks.length === 0) {
          const empty = document.createElement("p");
          empty.className = "card-note";
          empty.textContent = "Check a few messages first to see trending scam hooks.";
          topHooksBars.appendChild(empty);
        } else {
          const maxCount = Math.max(...stats.top_hooks.map((h) => h.count), 1);
          stats.top_hooks.forEach((h) => {
            const row = document.createElement("div");
            const head = document.createElement("div");
            head.className = "bar-row-head";
            const nameSpan = document.createElement("span");
            nameSpan.textContent = h.category_name;
            const countSpan = document.createElement("span");
            countSpan.textContent = String(h.count);
            head.appendChild(nameSpan);
            head.appendChild(countSpan);

            const track = document.createElement("div");
            track.className = "bar-track";
            const fill = document.createElement("div");
            fill.className = "bar-fill";
            fill.style.width = Math.round((h.count / maxCount) * 100) + "%";
            track.appendChild(fill);

            row.appendChild(head);
            row.appendChild(track);
            topHooksBars.appendChild(row);
          });
        }
      }

      if (historyRes.ok) {
        const items = await historyRes.json();
        historyList.textContent = "";
        if (!currentUser) {
          const promptBox = document.createElement("div");
          promptBox.className = "history-login-prompt";

          const msg = document.createElement("p");
          msg.textContent = t("history_login_prompt");
          promptBox.appendChild(msg);

          const loginLink = document.createElement("a");
          loginLink.href = "/auth.html";
          loginLink.className = "btn btn-secondary";
          loginLink.textContent = t("login_btn");
          promptBox.appendChild(loginLink);

          historyList.appendChild(promptBox);
        } else if (items.length === 0) {
          const empty = document.createElement("p");
          empty.className = "card-note";
          empty.textContent = "No messages checked yet. Tap an example card above to try.";
          historyList.appendChild(empty);
        } else {
          items.forEach((item) => {
            const card = document.createElement("article");
            card.className = "history-item";

            const top = document.createElement("div");
            top.className = "history-item-top";

            const badge = document.createElement("span");
            badge.className = "mini-badge " + item.risk_level;
            badge.textContent = VERDICT_LABEL_BY_RISK[item.risk_level] || item.risk_level.toUpperCase();
            top.appendChild(badge);

            const timeSpan = document.createElement("span");
            timeSpan.className = "history-time";
            timeSpan.textContent = formatCheckTime(item.created_at);
            top.appendChild(timeSpan);

            const pattern = document.createElement("strong");
            pattern.className = "history-pattern";
            pattern.textContent = item.scam_type;

            const preview = document.createElement("p");
            preview.className = "history-preview";
            preview.textContent = item.message_preview;

            card.appendChild(top);
            card.appendChild(pattern);
            card.appendChild(preview);
            historyList.appendChild(card);
          });
        }
      }
    } catch (_err) {
      // Fail quietly on radar refresh
    }
  }

  refreshRadarBtn.addEventListener("click", loadRadarAndHistory);

  // HOW IT WORKS SCROLL SPINE & STEP REVEAL ANIMATIONS
  function initHowItWorksTimeline() {
    const timeline = document.querySelector(".hiw-timeline");
    const steps = Array.from(document.querySelectorAll("#how-it-works .hiw-step"));
    if (!timeline || steps.length === 0) return;

    function updateProgressFromScroll() {
      const rect = timeline.getBoundingClientRect();
      const viewportAnchor = window.innerHeight * 0.55;
      const total = Math.max(rect.height, 1);
      const raw = (viewportAnchor - rect.top) / total;
      const clamped = Math.min(1, Math.max(0.12, raw));
      timeline.style.setProperty("--progress", clamped.toFixed(3));

      let closestIndex = 0;
      let closestDist = Infinity;
      steps.forEach((stepEl, idx) => {
        const sRect = stepEl.getBoundingClientRect();
        const center = sRect.top + sRect.height * 0.4;
        const dist = Math.abs(center - viewportAnchor);
        if (dist < closestDist) {
          closestDist = dist;
          closestIndex = idx;
        }
        if (sRect.top < window.innerHeight * 0.92) {
          stepEl.classList.add("is-visible");
        }
      });

      steps.forEach((stepEl, idx) => {
        stepEl.classList.toggle("is-active", idx === closestIndex);
      });
    }

    let rafPending = false;
    function scheduleScrollUpdate() {
      if (rafPending) return;
      rafPending = true;
      window.requestAnimationFrame(() => {
        rafPending = false;
        updateProgressFromScroll();
      });
    }

    if ("IntersectionObserver" in window) {
      const observer = new IntersectionObserver(
        (entries) => {
          entries.forEach((entry) => {
            if (entry.isIntersecting) {
              entry.target.classList.add("is-visible");
            }
          });
          scheduleScrollUpdate();
        },
        {
          root: null,
          rootMargin: "0px 0px -8% 0px",
          threshold: 0.12,
        }
      );
      steps.forEach((stepEl) => observer.observe(stepEl));
    } else {
      steps.forEach((stepEl) => stepEl.classList.add("is-visible"));
    }

    window.addEventListener("scroll", scheduleScrollUpdate, { passive: true });
    window.addEventListener("resize", scheduleScrollUpdate, { passive: true });
    updateProgressFromScroll();
  }

  // Initialize
  applyLanguage(currentLang);
  renderPracticeHookCheckboxes();
  initHowItWorksTimeline();
  loadHealth();
  loadAuthStatus().then(loadRadarAndHistory);
})();
