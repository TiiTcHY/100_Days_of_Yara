rule ransomnote_tengu
{
  meta:
    description = "Detects Tengu ransomware ransom note (TENGU.README.txt, [rand].README.txt, [rand2].README.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/tengu"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "Tengu"

  strings:
    $t = "TENGU" nocase
    $b = "Blog:" nocase

  condition:
    $t and $b
}
