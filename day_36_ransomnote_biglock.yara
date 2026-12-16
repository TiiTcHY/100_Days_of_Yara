rule ransomnote_biglock
{
  meta:
    description = "Detects BigLock ransomware ransom note (biglock.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/biglock"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "BigLock"

  strings:
    $s1 = "AND MARKED BY EXTENSION" nocase
    $s2 = "YOUR FILES ARE SAFE! ONLY MODIFIED :: ChaCha + AES" nocase
    $s3 = "you have to get RSA private key" nocase
    $s4 = "HOW to understand that we are NOT scammers?" nocase
    $s5 = "LIST OF ENCRYPTED FILES" nocase

  condition:
    3 of ($s*)
}
