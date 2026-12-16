rule ransomnote_killada
{
  meta:
    description = "Detects Killada ransomware ransom note (KILLADA_README.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/killada"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Killada"

  strings:
    $s1 = "protected by Killada Encrypter" nocase
    $s2 = "KILLADA ID:" nocase
    $s3 = "Contact Killada Operators to obtain a decryption key" nocase
    $s4 = "KILLADA SEC" nocase

  condition:
    2 of them
}
