rule ransomnote_nokoyawa
{
  meta:
    description = "Detects Nokoyawa ransomware ransom note (AWAYOKON-readme.txt, nokoyawa.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/nokoyawa"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "Nokoyawa"

  strings:
    $s1 = "6yofnrq7evqrtz3tzi3dkbrdovtywd35lx3iqbc5dyh367nrdh4jgfyd" nocase
    $s2 = "lirncvjfmdhv6samxvvlohfqx7jklfxoxj7xn3fh7qeabs3taemdsdqd" nocase
    $s3 = "we will leak your black shit to media" nocase
    $s4 = "To reach an agreement we offer you to visit our Onion Website" nocase

  condition:
    1 of ($s*)
}
