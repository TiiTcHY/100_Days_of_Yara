rule ransomnote_blacksnake
{
  meta:
    description = "Detects BlackSnake ransomware ransom note (UNLOCK_MY_FILES.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/blacksnake"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "BlackSnake"

  strings:
    $s1 = "blacksnaketeam@" nocase
    $s2 = "Send the transaction ID to" nocase
    $s3 = "but don't waste your time. Nobody can recover your files without our" nocase
    $s4 = "OUR ALT EMAIL ADDRESSES:" nocase
    $s5 = "with the subject 'TX ID'" nocase

  condition:
    2 of ($s*)
}
