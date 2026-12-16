rule ransomnote_luckbit
{
  meta:
    description = "Detects LuckBit ransomware ransom note (readme_k.log)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/luckbit"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "LuckBit"

  strings:
    $s1 = "luckbit53sdne5yd5vdekadhwnbzjyqlbjkc4g33hs6faphfkvivaeid" nocase
    $s2 = "znhsupport@protonmail.com" nocase
    $s3 = "MYR 20 million in BTC equivalent" nocase
    $s4 = "Urgent Notice - Your Data Has Been Encrypted" nocase

  condition:
    2 of ($s*)
}
