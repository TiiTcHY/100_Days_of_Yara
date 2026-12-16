rule ransomnote_prolock
{
  meta:
    description = "Detects ProLock ransomware ransom note ([HOW TO RECOVER FILES].TXT)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/prolock"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "ProLock"

  strings:
    $s1 = "encrypted by ProLock Ransomware" nocase
    $s2 = "[.:Nothing personal just business:.]" nocase
    $s3 = "chec1kyourf1les@protonmail.com" nocase
    $s4 = "msaoyrayohnp32tcgwcanhjouetb5k54aekgnwg7dcvtgtecpumrxpqd.onion" nocase
    $s5 = "The decryption keys will be stored for 1 month" nocase

  condition:
    3 of them
}
