rule ransomnote_trigona
{
  meta:
    description = "Detects Trigona ransomware ransom note (how_to_decrypt.hta)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/trigona"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Trigona"

  strings:
    $s1 = "<title>ENCRYPTED</title>" nocase
    $s2 = "the entire network is encrypted" nocase
    $s3 = "your business is losing money" nocase
    $s4 = "--START_OF_DATA--" nocase
    $s5 = "Auth Key copied to clipboard" nocase
    $s6 = "farusbig@tutanota.com" nocase
    $s7 = "3x55o3u2b7cjs54eifja5m3ottxntlubhjzt6k6htp5nrocjmsxxh7ad.onion" nocase

  condition:
    $s6 or $s7 or 3 of ($s1, $s2, $s3, $s4, $s5)
}
