rule ransomnote_clop
{
  meta:
    description = "Detects Clop ransomware ransom note (AAA_READ_AAA.TXT, Details_Cleo.txt, clop1.txt, clop2.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/clop"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Clop"

  strings:
    $s1 = "santat7kpllt6iyvqbr7q4amdv6dzrh6paatvyrzl7ry3zm72zigf4ad" nocase
    $s2 = "servicedigilogos@protonmail.com" nocase
    $s3 = "managersmaers@tutanota.com" nocase
    $s4 = "We are CL0P^_ group" nocase
    $s5 = "CL0P^_- LEAKS" nocase
    $s6 = "Photorec, RannohDecryptor etc. repair tools" nocase
    $s7 = "unlock@goto-pay.com" nocase
    $s8 = "/remote0/" nocase
    $s9 = "unlock@support-box.com" nocase
    $s10 = "WE DOWNLOADED ALL CLIENT'S SQL DATABASES" nocase

  condition:
    any of them
}
