rule ransomnote_abysslocker
{
  meta:
    description = "Detects Abyss Locker ransomware ransom note (WhatHappened.txt, [victim]-[encrypted_file].README_TO_RESTORE)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/abysslocker"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Abyss Locker"

  strings:
    $s1 = "We are the Abyss" nocase
    $s2 = "jqlcrn2fsfvxlngdq53rqyrwtwfrulup74xyle54bsvo3l2kgpeeijid" nocase
    $s3 = "jwqpucwiolhmivnqt7qwroezymksxfjsbj6pmg2lnnglqpoe26cwnryd" nocase

  condition:
    1 of ($s*)
}
