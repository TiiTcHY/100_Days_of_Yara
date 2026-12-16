rule ransomnote_nefilim
{
  meta:
    description = "Detects Nefilim ransomware ransom note (nefilim.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/nefilim"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Nefilim"

  strings:
    $s1 = "Two things have happened to your company" nocase
    $s2 = "hxt254aygrsziejn.onion" nocase
    $s3 = "Deanlivermore@protonmail.com" nocase
    $s4 = "robertatravels@mail.com" nocase
    $s5 = "Bernardocarlos@tutanota.com" nocase
    $s6 = "email to us 2 files from random computers" nocase

  condition:
    2 of ($s*)
}
