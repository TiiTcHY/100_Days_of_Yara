rule ransomnote_m3rx
{
  meta:
    description = "Detects M3RX ransomware ransom note (RECOVERY_NOTES.TXT)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/m3rx"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "M3RX"

  strings:
    $s1 = "pippahtohg6qgioqu3ixrsueefuw7thythmmeanyrgwn3eixcuu6jvqd" nocase
    $s2 = "encrypted with a military class algorithm" nocase
    $s3 = "We wipe out all your data from our database and give you a detailed security breach report" nocase
    $s4 = "DO NOT DELETE readme files." nocase
    $s5 = "9A1217BEDA4AB77052A25D17CB6FFB34AFA2BE462E607F2FD8E1DF1DDD4CA16A64E18B1A0BF2" nocase

  condition:
    2 of ($s*)
}
