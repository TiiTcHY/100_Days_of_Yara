rule ransomnote_targetcompany
{
  meta:
    description = "Detects TargetCompany ransomware ransom note (How to decrypt files.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/targetcompany"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "TargetCompany"

  strings:
    $s1 = "Your personal identifier:" nocase
    $s2 = "have been encrypted due to insufficient security" nocase
    $s3 = "The price depends on how fast you write to us" nocase
    $s4 = "Can I decrypt my data for free or through intermediaries?" nocase
    $s5 = "eghv5cpdsmuj5e6tpyjk5icgq642hqubildf6yrfnqlq3rmsqk2zanid.onion" nocase

  condition:
    3 of ($s*)
}
