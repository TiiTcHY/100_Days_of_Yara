rule ransomnote_revil
{
  meta:
    description = "Detects REvil/Sodinokibi ransomware ransom note (revil1.txt, revil2.txt, revil3.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/revil"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "REvil"

  strings:
    $s2 = "aplebzu47wgazapdqks6vrcv6zcnjppkbxbr6wketf56nf6aq2nmyoyd.onion" nocase
    $s3 = "decryptor.cc/" nocase
    $s6 = "Sodinokibi (REvil) Ransomware" nocase
    $s7 = "landxxeaf2hoyl2jvcwuazypt6imcsbmhb7kx3x33yhparvtmkatpaad.onion" nocase

  condition:
    any of ($s2, $s3, $s6, $s7)
}
