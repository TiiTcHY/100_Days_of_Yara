rule ransomnote_ragnarok
{
  meta:
    description = "Detects Ragnarok ransomware ransom note (ragnarok.txt, ragnarok.html)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/ragnarok"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Ragnarok"

  strings:
    $s1 = "asgardmaster5@protonmail.com" nocase
    $s2 = "ragnar0k@ctemplar.com" nocase
    $s3 = "j.jasonm@yandex.com" nocase
    $s4 = "send us your DEVICE ID after you decide to pay" nocase
    $s5 = "1 btcoin for per machine,5 bitcoins for all machines" nocase
    $s7 = "STOLEN BY RAGNAROK" nocase
    $s8 = "CHRISTIAN1986@TUTANOTA.COM" nocase
    $s9 = "sushlnty2j7qdzy64qnvyb6ajkwg7resd3p6agc2widnawodtcedgjid.onion" nocase

  condition:
    any of ($s1, $s2, $s3, $s4, $s5, $s7, $s8, $s9)
}
