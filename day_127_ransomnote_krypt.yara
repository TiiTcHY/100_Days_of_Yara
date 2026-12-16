rule ransomnote_krypt
{
  meta:
    description = "Detects Krypt ransomware ransom note (#HowToRecover.txt, HELPME.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/krypt"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Krypt"

  strings:
    $s1 = "decryptjhpol6zezc72xb2mofmi6o7xlvacnrpbuiczz2sz5ljurg4id" nocase
    $s2 = "decryptrrx2fojgfcof3aesrklj5obq7nmizyokq7ohzqxtwfcvtmwad" nocase

  condition:
    1 of them
}
