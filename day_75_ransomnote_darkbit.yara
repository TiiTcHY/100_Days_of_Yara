rule ransomnote_darkbit
{
  meta:
    description = "Detects DarkBit ransomware ransom note (RECOVERY_DARKBIT.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/darkbit"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "DarkBit"

  strings:
    $s1 = "iw6v2p3cruy7tqfup3yl4dgt4pfibfa3ai4zgnu5df2q3hus3lm7c7ad" nocase
    $s2 = "AB33BC51AFAC64D98226826E70B483593C81CB22E6A3B504F7A75348C38C862F00042F5245AC" nocase
    $s3 = "think about an apartheid regime" nocase

  condition:
    any of them
}
