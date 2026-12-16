rule ransomnote_warlock
{
  meta:
    description = "Detects Warlock ransomware ransom note (How to decrypt my data.txt, How_to_decrypt_my_data.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/warlock"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Warlock"

  strings:
    $s1 = "We are [Warlock Group]" nocase
    $s2 = "Warlock qTox ID" nocase
    $s3 = "/touchus.html" nocase
    $s4 = "a professional hack organization" nocase
    $s5 = "84490152E99B9EC4BCFE16080AFCFD6FDCD87512027E85DB318F7B3440982637FC2847F71685" nocase

  condition:
    2 of ($s*)
}
