rule ransomnote_gandcrab
{
  meta:
    description = "Detects GandCrab ransomware ransom note (RFNCW-DECRYPT.txt, gandcrab.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/gandcrab"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "GandCrab"

  strings:
    $s1 = "---BEGIN GANDCRAB KEY---" nocase ascii wide
    $s2 = "---BEGIN PC DATA---" nocase ascii wide
    $s3 = "gandcrabmfe6mnef.onion" nocase ascii wide
    $s4 = "---= GANDCRAB" nocase ascii wide

  condition:
    any of ($s*)
}
