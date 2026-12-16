rule ransomnote_ransomhouse
{
  meta:
    description = "Detects RansomHouse ransomware ransom note (How To Restore Your Files.txt, Restore Your Files.txt, White_Rabbit.txt; ASCII and UTF-16)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/ransomhouse"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "RansomHouse"

  strings:
    $s1 = "Welcome to the RansomHouse" ascii wide nocase
    $s4 = "t.me/ransom_house" ascii wide nocase
    $s5 = "t.me/RHouseNews" ascii wide nocase

  condition:
    any of ($s1, $s4, $s5)
}
