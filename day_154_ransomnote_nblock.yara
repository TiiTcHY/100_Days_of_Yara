rule ransomnote_nblock
{
  meta:
    description = "Detects NBlock ransomware ransom note (README_NBLOCK.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/nblock"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "NBlock"

  strings:
    $s1 = "nblockn6jjp3xxh2do4ckkcer7w54sube7jdqaq7ttfvucgz6nsi4fad" nocase
    $s2 = "Do NOT delete or modify key.bin" nocase
    $s3 = "All your files are locked with AES-256" nocase
    $s4 = "To Get your files Back To its Original form you need a decryptor" nocase

  condition:
    2 of ($s*)
}
