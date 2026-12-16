rule ransomnote_blacksuit
{
  meta:
    description = "Detects BlackSuit ransomware ransom note (README.BlackSuit.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/blacksuit"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "BlackSuit"

  strings:
    $s1 = "Extortioner named  BlackSuit has attacked your system" nocase
    $s2 = "Your safety service did a really poor job of protecting your files" nocase
    $s3 = "We (BlackSuit) are ready to give you an opportunity" nocase
    $s4 = "Good whatever time of day it is!" nocase

  condition:
    2 of ($s*)
}
