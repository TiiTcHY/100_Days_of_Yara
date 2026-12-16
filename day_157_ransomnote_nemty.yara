rule ransomnote_nemty
{
  meta:
    description = "Detects Nemty ransomware ransom note (nemty_v1.txt, nemty_v16.txt, nemty_v25.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/nemty"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Nemty"

  strings:
    $s1 = "NEMTY PROJECT" nocase
    $s2 = "NEMTY 2.5 REVENGE" nocase
    $s3 = "NEMTY DECRYPTION KEY" nocase
    $s4 = "<BEGIN NEMTY KEY>" nocase
    $s5 = "zjoxyw5mkacojk5ptn2iprkivg5clow72mjkyk5ttubzxprjjnwapkad" nocase
    $s6 = "nemty.hk/pay" nocase
    $s7 = "nemty.top/public/pay.php" nocase

  condition:
    1 of ($s*)
}
