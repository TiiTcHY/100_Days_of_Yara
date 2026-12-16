rule ransomnote_scarecrow
{
  meta:
    description = "Detects ScareCrow ransomware ransom note (readme.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/scarecrow"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "ScareCrow"

  strings:
    $s1 = "ScareCrow encrypted your files" nocase
    $s2 = "@ScareCrowRestore" nocase
    $s3 = "To restore contact us in telegram" nocase

  condition:
    2 of ($s*)
}
