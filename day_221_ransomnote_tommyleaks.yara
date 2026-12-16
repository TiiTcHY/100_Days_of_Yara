rule ransomnote_tommyleaks
{
  meta:
    description = "Detects TommyLeaks ransomware ransom note (TommyLeaks_Readme.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/tommyleaks"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "TommyLeaks"

  strings:
    $s1 = "This is TommyLeaks team" nocase
    $s2 = "Hi dears!" nocase
    $s3 = "xir242nunyist4d7ksfnfmhnjx4gvqbuzo7eax4o3abqjesbxjshh4qd" nocase
    $s4 = "deletion log, breach report" nocase
    $s5 = "for the investment purposes only" nocase

  condition:
    2 of ($s*)
}
