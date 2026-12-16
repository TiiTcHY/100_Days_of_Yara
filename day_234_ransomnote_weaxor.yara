rule ransomnote_weaxor
{
  meta:
    description = "Detects Weaxor ransomware ransom note (RECOVERY_INFO.txt, RECOVERY_INFO2.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/weaxor"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Weaxor"

  strings:
    $s1 = "weaxorpemwzoxg5cdvvfd77p3qczkxqii37ww4foo2n4jcft3mytbpyd" nocase
    $s2 = "To recover them you need decryption tool" nocase
    $s3 = "In order to return your files back you need decryption tool" nocase
    $s4 = "Limit for free decryption" nocase
    $s5 = "free decyrption for 3 files" nocase

  condition:
    $s1 or 2 of ($s*)
}
