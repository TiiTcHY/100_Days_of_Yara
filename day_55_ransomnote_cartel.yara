rule ransomnote_cartel
{
  meta:
    description = "Detects Cartel ransomware ransom note (cartel.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/cartel"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "Cartel"

  strings:
    $s1 = "cartelirsn5l54ehcbalyyqtfb3j7be2rpvf6ujayaf5qqmg3vlwiayd.onion" nocase
    $s2 = "/api/v1/landing/" nocase

  condition:
    any of them
}
