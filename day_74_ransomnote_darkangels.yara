rule ransomnote_darkangels
{
  meta:
    description = "Detects Dark Angels ransomware ransom note ([rand].README.txt, darkangels.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/darkangels"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Dark Angels"

  strings:
    $s1 = "D A R K A N G E L S T E A M" nocase
    $s2 = "EB66AAB860C618A4998118BC352BED9C9537EB3D7AC9BE1FFE548F68D921BB51A14BB177D99A" nocase
    $s3 = "056645f3ef148be3d6b782581cfd89100b8287d20cb13a9ad02f34982930d36346" nocase

  condition:
    any of them
}
