rule ransomnote_3am
{
  meta:
    description = "Detects 3AM ransomware ransom note (RECOVER-FILES.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/3am"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "3AM"

  strings:
    $s1 = "Hello. \"3 am\" The time of mysticism, isn't it?" nocase
    $s2 = "threeam7fj33rv5twe5ll7gcrp3kkyyt6ez5stssixnuwh4v3csxdwqd" nocase
    $s3 = "the systems \"show no signs of life\"" nocase
    $s4 = "We propose to reach an agreement and conclude a deal." nocase

  condition:
    2 of ($s*)
}
