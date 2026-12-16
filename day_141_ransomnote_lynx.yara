rule ransomnote_lynx
{
  meta:
    description = "Detects Lynx ransomware ransom note (README.txt, README_2.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/lynx"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Lynx"

  strings:
    $s1 = /lynx(ch|chat|blog)[a-z0-9]{40,60}\.onion/ nocase
    $s2 = "lynxblog.net" nocase
    $s3 = "Your data is stolen and encrypted." nocase
    $s4 = "Your unique identificator is" nocase

  condition:
    any of ($s1, $s2) or ($s3 and $s4)
}
