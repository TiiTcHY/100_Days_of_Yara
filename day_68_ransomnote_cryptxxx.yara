rule ransomnote_cryptxxx
{
  meta:
    description = "Detects CryptXXX ransomware ransom note (!Recovery_<rand>.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/cryptxxx"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "CryptXXX"

  strings:
    $a1 = "RZA4096" nocase
    $a2 = "apvc24autvavxuc6" nocase
    $b1 = "en-Xryption" nocase

  condition:
    any of them
}
