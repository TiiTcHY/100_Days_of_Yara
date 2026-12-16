rule ransomnote_locky
{
  meta:
    description = "Detects Locky ransomware ransom note (_Locky_recover_instructions.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/locky"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Locky"

  strings:
    $s1 = "All of your files are encrypted with RSA-2048 and AES-128 ciphers" nocase
    $s2 = "Decrypting of your files is only possible with the private key and decrypt program, which is on our secret server" nocase
    $s3 = "To receive your private key follow one of the links" nocase
    $s4 = "Your personal identification ID" nocase

  condition:
    2 of ($s*)
}
