rule ransomnote_kawalocker
{
  meta:
    description = "Detects KaWaLocker ransomware ransom note (!!Restore-My-file-Kavva.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/kawalocker"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "KaWaLocker"

  strings:
    $s1 = "KaWaLocker" ascii wide nocase
    $s2 = "kawasa2qo7345dt7ogxmx7qmn6z2hnwaoi3h5aeosupozkddqwp6lqqd" ascii wide nocase
    $s3 = "visit KaWa Blog" ascii wide nocase
    $s4 = "Our group cooperates with the mass media" ascii wide nocase

  condition:
    2 of them
}
