rule ransomnote_noname
{
  meta:
    description = "Detects NoName ransomware ransom note (HOW TO RECOVER YOUR FILES.TXT, HOW TO RECOVERY FILES.TXT)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/noname"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "NoName"

  strings:
    $s1 = "tufhackteam@gmail.com" nocase
    $s2 = "nonamehack2023@gmail.com" nocase
    $s3 = "nonamehack2023@tutanota.com" nocase
    $s4 = "nonamef5njcxkghbjequlibwe5d3t3li5tmyqdyarnrsryopvku76wqd" nocase
    $s5 = "7tkffbh3qiumpfjfq77plcorjmfohmbj6nwq5je6herbpya6kmgoafid" nocase
    $s6 = "noname2j6zkgnt7ftxsjju5tfd3s45s4i3egq5bqtl72kgum4ldc6qyd" nocase

  condition:
    1 of ($s*)
}
