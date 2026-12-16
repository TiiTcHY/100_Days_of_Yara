rule ransomnote_moneymessage
{
  meta:
    description = "Detects Money Message ransomware ransom note (money_message.txt, money_message.log)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/moneymessage"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Money Message"

  strings:
    $s1 = "\"Money message\" profitable organization" nocase
    $s2 = "blogvl7tjyjvsfthobttze52w36wwiz34hrfcmorgvdzb6hikucb7aqd" nocase
    $s3 = "chat.php?chatId=" nocase

  condition:
    any of ($s*)
}
