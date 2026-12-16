rule ransomnote_gunra
{
  meta:
    description = "Detects Gunra ransomware ransom note (R3ADM3.txt, R3ADM3_2.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/gunra"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Gunra"

  strings:
    $s1 = "nsnhzysbntsqdwpys6mhml33muccsvterxewh5rkbmcab7bg2ttevjqd.onion" nocase
    $s2 = "nms.lgiil72vkmdtbc3qv4tyq6wedyjxqr2qd4ze7xl2cxgerdnymxj7soqd.onion" nocase
    $s3 = "Gunra Ransomware Group" nocase
    $s4 = "This encryption was carried out for financial reasons" nocase

  condition:
    any of ($s*)
}
