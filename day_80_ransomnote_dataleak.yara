rule ransomnote_dataleak
{
  meta:
    description = "Detects DataLeak ransomware ransom note (!!!file was stolen!!!.txt, !!!start leak file!!!.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/dataleak"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "DataLeak"

  strings:
    $s1 = "woqjumaahi662ka26jzxyx7fznbp4kg3bsjar4b52tqkxgm2pylcjlad" nocase
    $s2 = "4A4966259BE6EB1341A2A6A06EA25D747354257EA47F5FD4987A0760FFAEAB1E8E8955A0354F" nocase

  condition:
    any of them
}
