rule ransomnote_cryptnet
{
  meta:
    description = "Detects CryptNet ransomware ransom note (RESTORE-FILES-<id>.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/cryptnet"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "CryptNet"

  strings:
    $s1 = "*** CRYPTNET RANSOMWARE ***" nocase
    $s2 = "cryptr3fmuv4di5uiczofjuypopr63x2gltlsvhur2ump4ebru2xd3yd" nocase

  condition:
    any of them
}
