rule ransomnote_qlocker
{
  meta:
    description = "Detects QLocker ransomware ransom note (!!!READ_ME.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/qlocker"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "QLocker"

  strings:
    $s1 = "encrypted using a private and unique key generated for the computer" nocase
    $s2 = "To purchase your key and decrypt your files, please follow these steps" nocase
    $s3 = "Dowload the Tor Browser" nocase
    $s4 = "Enter your Client Key" nocase
    $s5 = "gvka2m4qt5fod2fltkjmdk4gxh5oxemhpgmnmtjptms6fkgfzdd62tad.onion" nocase

  condition:
    3 of them
}
