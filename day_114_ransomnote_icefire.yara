rule ransomnote_icefire
{
  meta:
    description = "Detects IceFire ransomware ransom note (iFire-readme.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/icefire"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "IceFire"

  strings:
    $s1 = "nxx3cy6aee2s53v7v5pxrfv7crfssw7hmgejbj47cv6xuak3bgncllqd" nocase
    $s3 = "Restore your data posible only buying private key from us" nocase

  condition:
    $s1 or $s3
}
