rule ransomnote_lockbit
{
  meta:
    description = "Detects LockBit ransomware ransom note (ReadMeForDecrypt.txt, [id].README.txt, [rand].README.txt, lockbit2.txt, lockbit3.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/lockbit"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "LockBit"

  strings:
    $s1 = "LockBit 3.0 the world's fastest and most stable ransomware" nocase
    $s2 = "attacked by LockBit" nocase
    $s3 = "LockBit 2.0 Ransomware" nocase
    $s4 = /lockbit[a-z0-9]{3,12}[a-z0-9]{40,52}\.onion/ nocase
    $s5 = "Your personal Black ID" nocase
    $s6 = "paid training" nocase
    $s7 = "https://twitter.com/hashtag/lockbit" nocase
    $s8 = "Decryption ID:" nocase
    $s9 = "decoding.at" nocase
    $s10 = "bigblog.at" nocase

  condition:
    2 of ($s*)
}
