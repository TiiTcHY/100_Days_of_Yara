rule ransomnote_suncrypt
{
  meta:
    description = "Detects SunCrypt ransomware ransom note (suncrypt.html)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/suncrypt"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "SunCrypt"

  strings:
    $s1 = "ebwexiymbsib4rmw.onion" nocase
    $s2 = "nbzzb6sa6xuura2z.onion" nocase
    $s3 = "Copy & Paste this secret message to" nocase
    $s4 = "Offline how-to" nocase
    $s5 = "In case you decide not to cooperate, your private data will be published here or sold" nocase

  condition:
    2 of ($s*)
}
