rule ransomnote_doppelpaymer
{
  meta:
    description = "Detects DoppelPaymer ransomware ransom note (doppelpaymer1.txt, doppelpaymer2.txt, doppelpaymer3.txt, doppelpaymer4.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/doppelpaymer"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "DoppelPaymer"

  strings:
    $s1 = "hpoo4dosa3x4ognfxpqcrjwnsigvslm7kv6hvmhh2yqczaxy3j6qnwad.onion" nocase
    $s2 = "DO NOT RENAME/ MOVE/ DELETE the encrypted and readme files" nocase
    $s3 = "DO NOT RESET OR SHUTDOWN your PC or server" nocase
    $s4 = "btpsupport@protonmail.com" nocase
    $s6 = "Your files, backups and shadow copies are unavailable until you pay" nocase

  condition:
    1 of ($s*)
}
