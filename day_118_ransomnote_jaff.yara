rule ransomnote_jaff
{
  meta:
    description = "Detects Jaff ransomware ransom note (ReadMe.html)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/jaff"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Jaff"

  strings:
    $s1 = "jaff" nocase
    $s2 = "decryptor system" nocase
    $s3 = "rktazuzi7hbln7sy.onion" nocase
    $s4 = "Your decrypt ID:" nocase

  condition:
    2 of them
}
