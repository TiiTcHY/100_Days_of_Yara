rule ransomnote_ranzy
{
  meta:
    description = "Detects Ranzy ransomware ransom note (ranzy.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/ranzy"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "Ranzy"

  strings:
    $s1 = "eviluser@tutanota.com" nocase
    $s2 = "evilpr0ton@protonmail.com" nocase
    $s3 = "Your servers is LOCKED. Do not try to use other software." nocase
    $s4 = "personal id: {UID}" nocase

  condition:
    2 of them
}
