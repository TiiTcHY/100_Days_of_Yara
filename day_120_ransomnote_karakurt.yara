rule ransomnote_karakurt
{
  meta:
    description = "Detects Karakurt ransomware ransom note (!_karakurt_READ_ME_!.txt, alert!.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/karakurt"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Karakurt"

  strings:
    $s1 = "Karakurt Team" nocase
    $s2 = "Our motivation is purely financial" nocase
    $s3 = "We breached your internal network and took control over all of your systems" nocase
    $s4 = "we will start notifying your employees, clients, partners, subcontractors" nocase
    $s5 = "the closed online auction starts" nocase

  condition:
    2 of them
}
