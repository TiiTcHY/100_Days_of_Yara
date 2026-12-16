rule ransomnote_novagroup
{
  meta:
    description = "Detects Nova Group ransomware ransom note ([id].README.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/novagroup"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Nova Group"

  strings:
    $s1 = "NovaGroup2023" nocase
    $s2 = "novagroup@onionmail.org" nocase
    $s3 = "# Nova Group" nocase
    $s4 = "Do you need forensics?" nocase
    $s5 = "Your unique network Id:" nocase

  condition:
    2 of ($s*)
}
