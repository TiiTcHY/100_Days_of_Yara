rule ransomnote_chaos
{
  meta:
    description = "Detects Chaos ransomware ransom note (readme.chaos.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/chaos"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Chaos"

  strings:
    $s1 = "Our name is Chaos, and we would like to inform you about an important issue" nocase
    $s2 = "We conducted a professional security test, which fortunately was successful" nocase
    $s3 = "We offer a peaceful resolution to the matter" nocase
    $s4 = "hptqq2o2qjva7lcaaq67w36jihzivkaitkexorauw7b2yul2z6zozpqd.onion" nocase

  condition:
    2 of ($s*)
}
