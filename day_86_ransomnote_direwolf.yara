rule ransomnote_direwolf
{
  meta:
    description = "Detects DireWolf ransomware ransom note (HowToRecoveryFiles.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/direwolf"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "DireWolf"

  strings:
    $s1 = "direwolf3ddtab5anvhulcelauvoxu2a7l264hqs6vtxtgrqsjfvodid.onion" nocase
    $s2 = "direwolfcdkv5whaz2spehizdg22jsuf5aeje4asmetpbt6ri4jnd4qd.onion" nocase
    $s3 = "The anti-leakage system is useless to us" nocase
    $s4 = "your files are scheduled for public release after 30 working days" nocase
    $s5 = "We provide complimentary decryption testing services" nocase

  condition:
    2 of ($s*)
}
