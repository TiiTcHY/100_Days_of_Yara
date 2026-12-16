rule ransomnote_whitelock
{
  meta:
    description = "Detects WhiteLock ransomware ransom note (c0ntact.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/whitelock"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "WhiteLock"

  strings:
    $s1 = "l3e4ct2egnlfz4ymexwn66jlz55vrnnn72ub4u3xqdjcp7xel5hpbzqd" nocase
    $s2 = "unplanned, mandatory assessment of your network" nocase
    $s3 = "You have only 4 days to pay" nocase
    $s4 = "Log in using your client ID" nocase
    $s5 = "4 Bitcoins which is based on a detailed analysis" nocase

  condition:
    2 of ($s*)
}
