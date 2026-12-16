rule ransomnote_naga
{
  meta:
    description = "Detects Naga ransomware ransom note (READ_ME_NAGA_HACKERTEAM.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/naga"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Naga"

  strings:
    $s1 = "nagapay2ypwzsj7gb2hllyelhc6uepfrx7u356slaaemshrooxhbvfyd" nocase
    $s2 = "MAKE THE RIGHT CHOICE!" nocase
    $s3 = "WE ARE THE ONLY ONES WHO CAN RESTORE YOUR FILES!" nocase
    $s4 = "before your unique decryption key will be permanently deleted" nocase

  condition:
    2 of ($s*)
}
