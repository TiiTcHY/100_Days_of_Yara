rule ransomnote_deadbydawn
{
  meta:
    description = "Detects DEADbyDAWN ransomware ransom note (README0.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/deadbydawn"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "DEADbyDAWN"

  strings:
    $s1 = "DEADbyDAWN Team" nocase
    $s2 = "deritim@proton.me" nocase

  condition:
    any of them
}
