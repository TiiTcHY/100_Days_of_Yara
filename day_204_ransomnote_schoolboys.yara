rule ransomnote_schoolboys
{
  meta:
    description = "Detects Schoolboys ransomware ransom note (schoolboys.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/schoolboys"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "Schoolboys"

  strings:
    $o = "pnanlicgxkku2aonwsg2fwid3maycsso7joqnzp66wkfemzdk7ahsdid.onion" nocase
    $s1 = "Be not sad, money, it is only paper" nocase
    $s2 = "Your data are stolen and encrypted" nocase
    $s3 = "attack your company repeatedly again" nocase

  condition:
    $o and 2 of ($s*)
}
