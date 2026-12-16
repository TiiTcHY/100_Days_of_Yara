rule ransomnote_dennisthehitman
{
  meta:
    description = "Detects DennisTheHitman ransomware ransom note (how_to_back_files.html)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/dennisthehitman"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "DennisTheHitman"

  strings:
    $s1 = "wehavesolution@onionmail.org" nocase
    $s2 = "solution247days@outlook.com" nocase
    $s5 = "You will can send us 2-3 non-important files" nocase
    $s6 = "YOUR COMPANY NETWORK HAS BEEN PENETRATED" nocase

  condition:
    $s1 and $s2 and $s5 and $s6
}
