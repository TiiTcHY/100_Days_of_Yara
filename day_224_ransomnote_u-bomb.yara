rule ransomnote_u_bomb
{
  meta:
    description = "Detects U-Bomb ransomware ransom note (RECOVERY_INSTRUCTIONS.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/u-bomb"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "U-Bomb"

  strings:
    $s1 = "+++ YOUR COMPANY NETWORK HAS BEEN PENETRATED +++" nocase
    $s2 = "contiuevxdgdhn3zl2kubpajtfgqq4ssj2ipv6ujw7fwhggev3rk6hqd" nocase
    $s3 = "ellen0xffff@proton.me" nocase
    $s4 = "Your personal access token:" nocase
    $s5 = "You will can send us 3 files" nocase

  condition:
    2 of ($s*)
}
