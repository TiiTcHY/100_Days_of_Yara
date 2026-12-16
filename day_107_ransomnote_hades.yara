rule ransomnote_hades
{
  meta:
    description = "Detects Hades ransomware ransom note (hades.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/hades"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "Hades"

  strings:
    $s1 = "m6s6axasulxjkhzh.onion" nocase
    $s2 = "DONT try to change files by yourself, DONT use any third party software" nocase
    $s3 = "Its just a business. We absolutely do not care about you and your deals" nocase
    $s4 = "What happened? [+]" nocase
    $s5 = "ONE MORE TIME: Its in your interests to get your files back" nocase

  condition:
    $s1 or all of them
}
