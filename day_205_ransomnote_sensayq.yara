rule ransomnote_sensayq
{
  meta:
    description = "Detects SenSayQ ransomware ransom note ([id].README.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/sensayq"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "SenSayQ"

  strings:
    $s1 = "Your are locked by SenSayQ" nocase
    $s2 = "qn.support@cyberfear.com" nocase
    $s3 = "ppzmaodrgtg7r6zcputdlaqfliubmmjpo4u56l3ayckut3nyvw6dyayd.onion" nocase
    $s4 = "Dear managment!" nocase

  condition:
    2 of ($s*)
}
