rule ransomnote_blackfield
{
  meta:
    description = "Detects BlackField ransomware ransom note (BlackField-ReadMe.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/blackfield"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "BlackField"

  strings:
    $s1 = "We are the BlackField." nocase

  condition:
    $s1
}
