rule ransomnote_bitransomware
{
  meta:
    description = "Detects BitRansomware ransom note (bitransomware.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/bitransomware"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "BitRansomware"

  strings:
    $s1 = "The only method of recovering files is to purchase an unique decryptor" nocase
    $s2 = "The server with your decryptor is in a closed network TOR" nocase
    $s3 = "Alternate communication channel here:" nocase
    $s4 = "and open ticket" nocase
    $s5 = "yip.su/" nocase

  condition:
    3 of ($s*)
}
