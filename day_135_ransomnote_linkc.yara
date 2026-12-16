rule ransomnote_linkc
{
  meta:
    description = "Detects LinkC ransomware ransom note (!README!.TXT)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/linkc"
    confidence = "low"
    author = "TiiTcHY"
    threat_actor = "LinkC"

  strings:
    $s1 = "xs4psqhvekjle3qwyiav7dzccuo4ylw2eylvd3peuqrld74kzzjzhcyd" nocase
    $s2 = "Sensitive data on your network was exfiltrated and encrypted." nocase

  condition:
    any of ($s1, $s2)
}
