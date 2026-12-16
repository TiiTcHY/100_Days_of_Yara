rule ransomnote_payoutsking
{
  meta:
    description = "Detects PayoutsKing ransomware ransom note (readme_locker.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/payoutsking"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "PayoutsKing"

  strings:
    $s1 = "payoutsgn7cy6uliwevdqspncjpfxpmzgirwl2au65la7rfs5x3qnbqd" nocase
    $s2 = "74FB30F3FCC73D6B1BCE403238D082426F43D95F42CA25DF20CB278D91E8754B151651ED12DD" nocase
    $s3 = "contact us as soon as possible via the TOX chat platform" nocase
    $s4 = "exfiltrated data will be disclosed on our website" nocase

  condition:
    2 of ($s*)
}
