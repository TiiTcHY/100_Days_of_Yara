rule ransomnote_crytox
{
  meta:
    description = "Detects Crytox ransomware ransom note (crytox.hta)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/crytox"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Crytox"

  strings:
    $s1 = "closetrap@aol.com" nocase
    $s2 = "start UTOX" nocase
    $s3 = "<title>recovery tool</title>" nocase
    $s4 = "RunUTOX" nocase
    $s5 = "ID of your personal operator" nocase

  condition:
    2 of ($s*)
}
