rule ransomnote_xorist
{
  meta:
    description = "Detects Xorist ransomware ransom note (xorist.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/xorist"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Xorist"

  strings:
    $s1 = "fast_decrypt_and_protect@tutanota.com" nocase
    $s2 = "Encrtyption was produced using unique KEY" nocase
    $s3 = "you need to otbtain private key" nocase
    $s4 = "is locate on a secret server on the internet" nocase
    $s5 = "1NJNG57hFPPcmSmFYbxKmL33uc5nLwYLCK" nocase
    $s6 = "www.localbitcoin.com" nocase

  condition:
    2 of ($s*)
}
