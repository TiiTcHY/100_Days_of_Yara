rule ransomnote_ftcode
{
  meta:
    description = "Detects FTCode ransomware ransom note (ftcode.htm)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/ftcode"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "FTCode"

  strings:
    $s1 = "All your files was encrypted!" nocase
    $s2 = "Your personal KEY:" nocase
    $s3 = "Decoders of other users is not suitable to back your files" nocase
    $s4 = "As evidence, we can for free back one file" nocase
    $s5 = "?guid=" nocase

  condition:
    3 of ($s*)
}
