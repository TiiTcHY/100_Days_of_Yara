rule ransomnote_obscura
{
  meta:
    description = "Detects Obscura ransomware ransom note (README-OBSCURA.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/obscura"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Obscura"

  strings:
    $s1 = "Your company has failed a simple penetration test" nocase
    $s2 = "obscurad3aphckihv7wptdxvdnl5emma6t3vikcf3c5oiiqndq6y6xad" nocase
    $s3 = "Obscura. 2025." nocase
    $s4 = "They will not help you; they are your enemies" nocase
    $s5 = "You have about 240 hours to respond" nocase

  condition:
    2 of ($s*)
}
