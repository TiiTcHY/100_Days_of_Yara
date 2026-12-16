rule ransomnote_zeon
{
  meta:
    description = "Detects Zeon ransomware ransom note (zeon.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/zeon"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Zeon"

  strings:
    $s1 = "currently encrypted by ZEON strain" nocase
    $s2 = "zeonrefpbompx6rwdqa5hxgtp2cxgfmoymlli3azoanisze33pp3x3yd" nocase

  condition:
    $s1 or $s2
}
