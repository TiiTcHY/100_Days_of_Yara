rule ransomnote_play
{
  meta:
    description = "Detects Play ransomware ransom note (ReadMe.txt, ReadMe2.txt, play.txt; short notes, low specificity)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/play"
    confidence = "low"
    author = "TiiTcHY"
    threat_actor = "Play"

  strings:
    $s1 = /PLAY\r?\n(news portal|[a-z0-9]+@gmx\.(com|de))/
    $s2 = "PLAY Ransomware Team"
    $s3 = "News portal, tor network links:" nocase

  condition:
    any of them
}
