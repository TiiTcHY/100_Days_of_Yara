rule ransomnote_clearwater
{
  meta:
    description = "Detects Clearwater ransomware ransom note (CLEARWATER_README.txt, CLEARWATER_README_2.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/clearwater"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Clearwater"

  strings:
    $s1 = "encrypted by CLEARWATER Ransomware" nocase
    $s2 = "b6rgpykvtyqah4q5tii25ouevr5g3u2s7pqc24jdlyhrfms3itljtkqd" nocase
    $s3 = "@CLEARWATERRECOVERY" nocase

  condition:
    any of them
}
