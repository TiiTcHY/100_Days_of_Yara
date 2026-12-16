rule ransomnote_ailock
{
  meta:
    description = "Detects AiLock ransomware ransom note (ReadMe[1].txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/ailock"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "AiLock"

  strings:
    $s1 = "The key data points of your network has been compromised" nocase
    $s2 = "all of your company's critical data has been transferred to our secure systems" nocase
    $s3 = "PDPL (Personal Data Protection Law)" nocase
    $s4 = "We will provide a full deletion log." nocase
    $s5 = "qs6wu56n2adj7qrjg25dhcux2nislvjouffpzldj23e4y72akoid" nocase

  condition:
    3 of ($s*)
}
