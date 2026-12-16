rule ransomnote_ralord
{
  meta:
    description = "Detects RALord ransomware ransom note (README-<id>.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/ralord"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "RALord"

  strings:
    $s1 = "RALord ransomware" nocase
    $s2 = "you under controll by RLord ransomware" nocase
    $s3 = "ralord3htj7v2dkavss2hjzviviwgsf4anfdnihn5qcjl6eb5if3cuqd.onion" nocase
    $s4 = "please make sure to accept our rules, its easy" nocase
    $s5 = "0C8E5B45C57AE244E9C904C5BC74F73306937469D9CEA22541CA69AC162B8D42A20F4C0382AC" nocase

  condition:
    3 of them
}
