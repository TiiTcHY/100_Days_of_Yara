rule ransomnote_nullbulge
{
  meta:
    description = "Detects NullBulge ransomware ransom note ([rand].README.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/nullbulge"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "NullBulge"

  strings:
    $s1 = "NULLBULGE LOCK - BASED ON LOCKBIT" nocase
    $s2 = "nullblgtk7dwzpfklgktzll27ovvnj7pvqkoprmhubnnb32qcbmcpgid" nocase
    $s3 = "goocasino.org" nocase
    $s4 = "nullbulge.com" nocase
    $s5 = "we require an xmr payment" nocase

  condition:
    2 of ($s*)
}
