rule ransomnote_yanluowang
{
  meta:
    description = "Detects Yanluowang ransomware ransom note (yanluowang.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/yanluowang"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Yanluowang"

  strings:
    $s1 = "cang.leen@mailfence" nocase
    $s2 = "yan.laowang@mailfence" nocase
    $s3 = "Keep us for fools)" nocase
    $s4 = "Hi, since you are reading this it means you have been hacked." nocase
    $s5 = "continue DDoS, calls to employees and business partners" nocase

  condition:
    2 of ($s*)
}
