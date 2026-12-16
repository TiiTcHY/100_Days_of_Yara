rule ransomnote_darkpower
{
  meta:
    description = "Detects DarkPower ransomware ransom note (readme.pdf)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/darkpower"
    confidence = "low"
    author = "TiiTcHY"
    threat_actor = "DarkPower"

  strings:
    $s1 = "D:20230128235909+03'00'"
    $s2 = "/Title(Print)"
    $s3 = "/Producer(iLovePDF)"

  condition:
    all of them
}
