rule ransomnote_nightspire
{
  meta:
    description = "Detects NightSpire ransomware ransom note ([NSPIRE_MSG].txt, nightspire_readme.txt, readme.txt, readme_2.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/nightspire"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "NightSpire"

  strings:
    $s1 = "NightSpire Encryption Notice" nocase
    $s2 = "encrypted by NIGHTSPIRE Ransomware" nocase
    $s3 = "nightspireteam.receiver@onionmail.org" nocase
    $s4 = "night.spire.team@proton.me" nocase
    $s5 = "nspiremkiq44zcxjbgvab4mdedyh2pzj5kzbmvftcugq3mczx3dqogid" nocase
    $s6 = "a2lyiiaq4n74tlgz4fk3ft4akolapfrzk772dk24iq32cznjsmzpanqd" nocase
    $s7 = "nspireyzmvapgiwgtuoznlafqvlyz7ey6himtgn5bdvdcowfyto3yryd" nocase

  condition:
    1 of ($s*)
}
