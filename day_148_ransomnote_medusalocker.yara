rule ransomnote_medusalocker
{
  meta:
    description = "Detects MedusaLocker ransomware ransom note (HOW_TO_RECOVER_DATA.html)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/medusalocker"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "MedusaLocker"

  strings:
    $s3 = "qd7pcafncosqfqu3ha6fcx4h6sr7tzwagzpcdcnytiw3b6varaeqv5yd" nocase
    $s5 = "ithelp07@" nocase

  condition:
    any of ($s3, $s5)
}
