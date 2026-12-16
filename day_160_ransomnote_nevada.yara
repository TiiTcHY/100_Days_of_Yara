rule ransomnote_nevada
{
  meta:
    description = "Detects Nevada ransomware ransom note (readme.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/nevada"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Nevada"

  strings:
    $s1 = "nevcorps5cvivjf6i2gm4uia7cxng5ploqny2rgrinctazjlnqr2yiyd" nocase
    $s2 = "The cat is out of the bag." nocase
    $s3 = "Pay a ransom and save your reputation" nocase
    $s4 = "Wait for a miracle and lose precious time" nocase

  condition:
    2 of ($s*)
}
