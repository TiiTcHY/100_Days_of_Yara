rule ransomnote_diavol
{
  meta:
    description = "Detects Diavol ransomware ransom note (diavol1.txt, diavol2.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/diavol"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "Diavol"

  strings:
    $a1 = "Your network was ATTACKED, your computers and servers were LOCKED." nocase
    $a2 = "You need to buy decryption tool for restore the network." nocase
    $a3 = "%cid_bot%" nocase
    $a4 = "r2gttyb5vqu6swf5" nocase
    $b1 = "You've been hacked. All your corporate network servers and workstations are encrypted." nocase
    $b2 = "Your company is a victim of double extortion ransomware attack." nocase
    $b3 = "7ypnbv3snejqmgce4kbewwvym4cm5j6lkzf2hra2hyhtsvwjaxwipkyd" nocase

  condition:
    2 of ($a*) or 2 of ($b*)
}
