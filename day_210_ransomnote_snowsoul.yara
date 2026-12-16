rule ransomnote_snowsoul
{
  meta:
    description = "Detects SnowSoul ransomware ransom note (SnowSoul.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/snowsoul"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "SnowSoul"

  strings:
    $s1 = "qingtam@proton.me" nocase
    $s2 = "snowsoul@mail2tor.co" nocase
    $s3 = "You only need to pay $8,000" nocase
    $s4 = "torpje7g4vkxiqgc473dro7onbpkgmryhj6jd67anwy5jh7jknsjuzid.onion" nocase
    $s5 = "SnowSoul" nocase

  condition:
    3 of ($s*)
}
