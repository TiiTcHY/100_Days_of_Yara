rule ransomnote_thegentlemen
{
  meta:
    description = "Detects TheGentlemen ransomware ransom note (README-GENTLEMEN.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/thegentlemen"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "TheGentlemen"

  strings:
    $s1 = "Gentlemen, your network" nocase
    $s2 = "TOX CONTACT - RECOVER YOUR FILES" nocase
    $s3 = "COOPERATE TO PREVENT DATA LEAK" nocase
    $s4 = "CONTACT TO PREVENT DATA LEAK" nocase
    $s5 = "Any other means of communication are fake and may be set up by third parties" nocase
    $s6 = "fundamental mathematical reality" nocase

  condition:
    3 of ($s*)
}
