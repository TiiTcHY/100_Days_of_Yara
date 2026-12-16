rule ransomnote_netwalker
{
  meta:
    description = "Detects Netwalker ransomware ransom note (netwalker.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/netwalker"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Netwalker"

  strings:
    $s1 = "Your files are encrypted by Netwalker" nocase
    $s2 = "pb36hu4spl6cyjdfhing7h3pw6dhpk32ifemawkujj4gp33ejzdq3did" nocase
    $s3 = "rnfdsgm6wb6j6su5txkekw4u4y47kp2eatvu7d6xhyn5cs4lt4pdrqqd" nocase
    $s4 = "Rebooting/shutdown will cause you to lose files without the possibility of recovery" nocase
    $s5 = "Put your personal code in the input form" nocase

  condition:
    2 of ($s*)
}
