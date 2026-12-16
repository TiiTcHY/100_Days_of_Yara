rule ransomnote_kraken
{
  meta:
    description = "Detects Kraken ransomware ransom note (_readme_you_ws_hacked_.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/kraken"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "Kraken"

  strings:
    $s1 = "bd56nsu2p5wnosagb7ipzk33efhhufjmc2sy4yqr3upyxulg535gemqd" nocase
    $s2 = "Do not interrupt encryption process, it causes full data loss" nocase
    $s3 = "Hello dear user!" nocase
    $s4 = "decrypt one non-important file for free" nocase

  condition:
    1 of ($s1,$s2) or all of them
}
