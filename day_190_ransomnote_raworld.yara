rule ransomnote_raworld
{
  meta:
    description = "Detects RA World ransomware ransom note (Data breach warning.txt, README_Howtorecover.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/raworld"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "RA World"

  strings:
    $s1 = "# RA World" nocase
    $s2 = "We are RA World Ransomware!" nocase
    $s3 = "raworldw32b2qxevn3gp63pvibgixr4v75z62etlptg3u3pmajwra4ad.onion" nocase
    $s4 = "Ger more information from Tor office website" nocase
    $s5 = "## RA World Office Site:" nocase
    $s6 = "We have no other contacts." nocase
    $s7 = "We don't have any other contacts." nocase

  condition:
    3 of them
}
