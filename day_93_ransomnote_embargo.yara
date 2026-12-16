rule ransomnote_embargo
{
  meta:
    description = "Detects Embargo ransomware ransom note (HOW_TO_RECOVER_FILES.txt, HOW_TO_RECOVER_FILES_2.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/embargo"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Embargo"

  strings:
    $s1 = "Your network has been chosen for Security Audit by EMBARGO Team" nocase
    $s2 = "embargobe3n5okxyzqphpmk3moinoap2snz5k6765mvtkk7hhi544jid.onion" nocase
    $s3 = "9500B1A73716BCF40745086F7184A33EA0141B7D3F852431C8FDD2E1E8FAF9277E9FDC117B47" nocase
    $s4 = "Speak for yourself. Our team has many years experience" nocase

  condition:
    2 of ($s*)
}
