rule ransomnote_sinobi
{
  meta:
    description = "Detects Sinobi ransomware ransom note (README.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/sinobi"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Sinobi"

  strings:
    $s1 = "we are Sinobi Group" nocase
    $s2 = "sinobi7yuoppj76qnkwiobwfc2qve2xkv2ckvzyyjblwd7ucpptl62ad.onion" nocase
    $s3 = "chat.sinobi.us.org" nocase
    $s4 = "Keep in mind that we got your income/insurance documents" nocase

  condition:
    2 of ($s*)
}
