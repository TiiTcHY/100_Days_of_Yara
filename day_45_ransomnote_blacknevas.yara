rule ransomnote_blacknevas
{
  meta:
    description = "Detects Black Nevas ransomware ransom note (how_to_decrypt.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/blacknevas"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Black Nevas"

  strings:
    $s1 = "t.me/BlackNevas" nocase
    $s2 = "Your confidential data is at risk" nocase
    $s3 = "happyCarter@mail.com" nocase
    $s4 = "compsupp@techie.com" nocase
    $s5 = "Industrial and economic espionage" nocase
    $s6 = "Your computer ID:" nocase

  condition:
    2 of ($s*)
}
