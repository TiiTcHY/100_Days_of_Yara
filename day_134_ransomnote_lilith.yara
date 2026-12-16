rule ransomnote_lilith
{
  meta:
    description = "Detects Lilith ransomware ransom note (lilith.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/lilith"
    confidence = "low"
    author = "TiiTcHY"
    threat_actor = "Lilith"

  strings:
    $s1 = "yeuajcizwytgmrntijhxphs6wn5txp2prs6rpndafbsapek3zd4ubcid" nocase
    $s2 = "Our poison ID:" nocase
    $s3 = "All your important files have been encrypted and stolen!" nocase

  condition:
    all of them
}
