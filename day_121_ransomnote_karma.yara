rule ransomnote_karma
{
  meta:
    description = "Detects Karma ransomware ransom note (KARMA-ENCRYPTED.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/karma"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Karma"

  strings:
    $s1 = "Your network has been breached by Karma ransomware group" nocase
    $s2 = "3nvzqyo6l4wkrzumzu5aod7zbosq4ipgf7ifgj3hsvbcr5vcasordvqd" nocase
    $s3 = "Mikedillov1986@onionmail.org" nocase
    $s4 = "Kirklord1967@tutanota.com" nocase
    $s5 = "leonardred1989@protonmail.com" nocase

  condition:
    2 of them
}
