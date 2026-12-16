rule ransomnote_nova
{
  meta:
    description = "Detects Nova ransomware ransom note (README-NOVA.me)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/nova"
    confidence = "low"
    author = "TiiTcHY"
    threat_actor = "Nova"

  strings:
    $s1 = "README-NOVA" nocase
    $s2 = "Nova ransomware" nocase

  condition:
    1 of ($s*)
}
