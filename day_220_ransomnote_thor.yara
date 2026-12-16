rule ransomnote_thor
{
  meta:
    description = "Detects Thor ransomware ransom note (thor.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/thor"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Thor"

  strings:
    $s1 = "We are #======THOR======#" nocase
    $s2 = "-=[ YOUR FILES ARE LOCKED ]=-" nocase
    $s3 = "THOR Recovery Service" nocase
    $s4 = "We’ll decrypt SOME FILES FREE" nocase
    $s5 = "-=[ OUR OFFER ]=-" nocase

  condition:
    3 of ($s*)
}
