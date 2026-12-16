rule ransomnote_dragonforce
{
  meta:
    description = "Detects DragonForce ransomware ransom note ([rand].README.txt, readme.xt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/dragonforce"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "DragonForce"

  strings:
    $s1 = "3pktcrcbmssvrnwe5skburdwe2h3v6ibdnn5kbjqihsg6eu6s6b7ryqd.onion" nocase
    $s3 = "1C054B722BCBF41A918EF3C485712742088F5C3E81B2FDD91ADEA6BA55F4A856D90A65E99D20" nocase
    $s4 = "DragonForce Ransomware Cartel" nocase
    $s5 = "01000100 01110010 01100001 01100111 01101111 01101110" nocase

  condition:
    any of them
}
