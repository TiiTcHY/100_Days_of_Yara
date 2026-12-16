rule ransomnote_shadow
{
  meta:
    description = "Detects Shadow ransomware ransom note ([rand].README.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/shadow"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "Shadow"

  strings:
    $o = "lc65fb3wrvox6xlyn4hklwjcojau55diqxxylqs4qsfng23ftzijnxad.onion" nocase
    $s1 = "Your files was encrypted by Shadow Ransomware" nocase
    $s2 = "Be not sad, money, it is only paper" nocase
    $s3 = "Your data are stolen and encrypted" nocase

  condition:
    $o and 2 of ($s*)
}
