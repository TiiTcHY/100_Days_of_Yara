rule ransomnote_cuba
{
  meta:
    description = "Detects Cuba ransomware ransom note (cuba.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/cuba"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Cuba"

  strings:
    $s1 = "cuba4ikm4jakjgmkezytyawtdgr2xymvy6nvzgw5cglswg3si76icnqd" nocase
    $s2 = "admin@cuba-supp.com" nocase
    $s3 = "cuba_support@exploit.im" nocase
    $s4 = "roselondon@cock.li" nocase

  condition:
    any of them
}
