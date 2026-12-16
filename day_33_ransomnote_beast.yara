rule ransomnote_beast
{
  meta:
    description = "Detects Beast ransomware ransom note (readme.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/beast"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Beast"

  strings:
    $s1 = "mastadonster@onionmail.org" nocase
    $s2 = "iamaduck7@onionmail.org" nocase
    $s3 = "thesecure.biz" nocase
    $s4 = "BEAST ransomware" nocase
    $s5 = "YOUR FILES ARE ENCRYPTED AND STOLEN!" nocase

  condition:
    2 of ($s*)
}
