rule ransomnote_rook
{
  meta:
    description = "Detects Rook ransomware ransom note (rook.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/rook"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Rook"

  strings:
    $s1 = "[+]Whats Happen?[+]" nocase
    $s2 = "all files on you computer has expansion robet" nocase
    $s3 = "rook@onionmail.org" nocase
    $s4 = "securityRook@onionmail.org" nocase
    $s5 = "gamol6n6p2p4c3ad7gxmx3ur7wwdwlywebo2azv3vv5qlmjmole2zbyd.onion" nocase
    $s6 = "attacks on us will make us even stronger" nocase

  condition:
    3 of ($s*)
}
