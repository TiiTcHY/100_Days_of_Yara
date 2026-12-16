rule ransomnote_aware
{
  meta:
    description = "Detects Aware ransomware ransom note (README.[rand].txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/aware"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "Aware"

  strings:
    $s2 = "Your network has been breached. Data has been encrypted and stolen." nocase

  condition:
    $s2
}
