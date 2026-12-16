rule ransomnote_hyflock
{
  meta:
    description = "Detects HYFlock ransomware ransom note (How to Restore My Files.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/hyflock"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "HYFlock"

  strings:
    $s1 = "HYFlock employs military-grade AES-128-CTR" nocase
    $s2 = "ENTERPRISE SECURITY SOLUTIONS" nocase
    $s3 = "ALL YOUR FILE AND DATA WAS BS STOLEN" nocase
    $s4 = "HYFlock Security | Official Notice" nocase
    $s5 = "YOUR VICTIM IDENTIFIER" nocase

  condition:
    2 of them
}
