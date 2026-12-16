rule ransomnote_snatch
{
  meta:
    description = "Detects Snatch ransomware ransom note (snatch.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/snatch"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Snatch"

  strings:
    $s1 = "legalrestore@airmail.cc" nocase
    $s2 = "2020host2021@tutanota.com" nocase
    $s3 = "The header of letter must contain extension of encrypted files" nocase
    $s4 = "Do not edit or delete any virtual machines files" nocase
    $s5 = "we am ready to decrypt any three files" nocase

  condition:
    3 of ($s*)
}
