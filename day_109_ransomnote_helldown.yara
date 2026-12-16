rule ransomnote_helldown
{
  meta:
    description = "Detects Helldown ransomware ransom note (Readme.[id].txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/helldown"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Helldown"

  strings:
    $s1 = "helldown@onionmail.org" nocase
    $s2 = "onyxcym4mjilrsptk5uo2dhesbwntuban55mvww2olk5ygqafhu3i3yd" nocase
    $s3 = "Hello dear Management of Active directory domain" nocase
    $s4 = "to setle the matter before any losses occurs" nocase
    $s5 = "cantact us" nocase

  condition:
    2 of them
}
