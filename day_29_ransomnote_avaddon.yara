rule ransomnote_avaddon
{
  meta:
    description = "Detects Avaddon ransomware ransom note (avaddon.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/avaddon"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Avaddon"

  strings:
    $s1 = "avaddongun7rngel.onion" nocase
    $s2 = "avaddonbotrxmuyl.onion" nocase
    $s3 = "DO NOT DELETE THIS FILE UNTIL ALL YOUR DATA HAVE BEEN RECOVERED" nocase
    $s5 = "If you do not contact as in a 3 days" nocase

  condition:
    $s1 or $s2 or ($s3 and $s5)
}
