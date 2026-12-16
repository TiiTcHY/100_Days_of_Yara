rule ransomnote_akira
{
  meta:
    description = "Detects Akira ransomware ransom note (akira_readme.txt, akira_readme_2.txt, akira_readme_3.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/akira"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Akira"

  strings:
    $s1 = "Whatever who you are and what your title is" nocase
    $s2 = "akiral2iz6a7qgd3ayp3l6yub7" nocase
    $s3 = "akiralkzxzq2dsrzsrvbr2xgbbu2wgsmxryd4csgfameg52n7efvr2id" nocase
    $s4 = "Hi friends," nocase
    $s5 = "Negotiations with Akira can only be conducted in a chat room" nocase

  condition:
    2 of ($s*)
}
