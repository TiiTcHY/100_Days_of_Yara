rule ransomnote_blackhunt
{
  meta:
    description = "Detects BlackHunt ransomware ransom note (#BlackHunt_ReadMe.html, #BlackHunt_ReadMe.txt); low confidence, sample note could not be inspected"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/blackhunt"
    confidence = "low"
    author = "TiiTcHY"
    threat_actor = "BlackHunt"

  strings:
    $s1 = "BlackHunt" nocase ascii wide
    $s2 = "Black Hunt" nocase ascii wide
    $s3 = "BlackHunt_ReadMe" nocase ascii wide
    $s4 = "BlackHunt_Private.key" nocase ascii wide

  condition:
    any of them
}
