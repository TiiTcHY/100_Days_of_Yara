rule ransomnote_hellcat
{
  meta:
    description = "Detects HellCat ransomware ransom note (_README_.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/hellcat"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "HellCat"

  strings:
    $s1 = "hellcakbszllztlyqbjzwcbdhfrodx55wq77kmftp4bhnhsnn5r3odad" nocase
    $s2 = "h3llr4ns@onionmail.com" nocase

  condition:
    $s1 or $s2
}
