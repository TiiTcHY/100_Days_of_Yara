rule ransomnote_booba
{
  meta:
    description = "Detects Booba ransomware ransom note (booba.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/booba"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Booba"

  strings:
    $s1 = "We represent the Booba team" nocase
    $s2 = "Silence Keepers" nocase
    $s3 = "The Booba Team" nocase
    $s4 = "Dear Valued Partners" nocase
    $s5 = "Use authorization code" nocase

  condition:
    2 of ($s*)
}
