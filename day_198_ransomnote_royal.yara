rule ransomnote_royal
{
  meta:
    description = "Detects Royal ransomware ransom note (royal.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/royal"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Royal"

  strings:
    $s1 = "your system were hit by Royal ransomware" nocase
    $s2 = "royal2xthig3ou5hd7zsliqagy6yygk2cdelaxtni2fyad6dpmpxedid.onion" nocase
    $s3 = "Royal offers you a unique deal" nocase
    $s4 = "Try Royal today and enter the new era of data security" nocase
    $s5 = "modest royalty" nocase

  condition:
    3 of ($s*)
}
