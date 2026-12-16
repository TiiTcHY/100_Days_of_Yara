rule ransomnote_phobos
{
  meta:
    description = "Detects Phobos ransomware ransom note (phobos.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/phobos"
    confidence = "low"
    author = "TiiTcHY"
    threat_actor = "Phobos"

  strings:
    $s1 = "teamchic@yandex.com" nocase
    $s2 = "teamchica@yandex.com" nocase
    $s3 = "teamchic@jabb.im" nocase
    $s4 = "teamchic@exploit.im" nocase

  condition:
    1 of ($s*)
}
