rule ransomnote_relic
{
  meta:
    description = "Detects Relic ransomware ransom note (UNLOCK_FILES.<id>.HTML)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/relic"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Relic"

  strings:
    $s1 = "[ Welcome to Relic Project ]" nocase
    $s2 = "WE DESTROYED YOU BACKUPS" nocase
    $s3 = "OH MY GOD, WHAT DOES IT MEAN?" nocase
    $s4 = "YOU'RE THE DECISION MAKER" nocase
    $s5 = "chatc46k7dqtvvrgfqjs6vxrwnmudko2ptiqvlb7doqxxqtjc22tsiad.onion" nocase

  condition:
    3 of them
}
