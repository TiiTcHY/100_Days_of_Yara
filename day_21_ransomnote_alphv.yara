rule ransomnote_alphv
{
  meta:
    description = "Detects ALPHV (BlackCat) ransomware ransom note (JX34qQm7.txt, alphv1.txt, alphv2.txt, alphv3.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/alphv"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "ALPHV (BlackCat)"

  strings:
    $k = "?access-key=" nocase
    $a1 = "Data on Your network was exfiltrated and encrypted." nocase
    $a2 = "DO NOT MODIFY ENCRYPTED FILES YOURSELF." nocase
    $a3 = "DO NOT MODIFY FILES YOURSELF." nocase
    $a4 = "alphvmmm27o3abo3r2mlmjrpdmzle3rykajqc5xsj7j7ejksbpsa36ad" nocase
    $a5 = "${EXTENSION}" nocase
    $a6 = "Sensitive data on your" nocase

  condition:
    $k and 2 of ($a*)
}
