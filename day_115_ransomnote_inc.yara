rule ransomnote_inc
{
  meta:
    description = "Detects INC ransomware ransom note (INC-README.txt, INC-README2.txt, INC-README3.txt, INC-README4.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/inc"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "INC"

  strings:
    $s1 = "incpaysp74dphcbjyvg2eepxnl3tkgt5mq5vd4tnjusoissz342bdnad" nocase
    $s2 = "incblog7vmuq7rktic73r4ha4j757m3ptym37tyvifzp2roedyyzzxid" nocase
    $s3 = "incblog6qu4y4mm4zvw5nrmue6qbwtgjsxpw6b7ixzssu36tsajldoad" nocase
    $s4 = "incpaykabjqc2mtdxq6c23nqh4x6m5dkps5fr6vgdkgzp5njssx6qkid" nocase
    $s5 = "http://incapt.su" nocase

  condition:
    1 of them
}
