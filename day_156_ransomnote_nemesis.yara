rule ransomnote_nemesis
{
  meta:
    description = "Detects Nemesis ransomware ransom note ([rand].README.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/nemesis"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Nemesis"

  strings:
    $s1 = "k7kzrgcoxsjm7fujj5votltw44vhidneye2dkzcnrw7k7gihhpxmctqd" nocase
    $s2 = "D1F9B62B1505674B719AD0E4FA7DE03A87646BDC" nocase
    $s3 = "ONLY OUR decryptor can get your files back" nocase
    $s4 = "We are not a politically motivated group - we are only interested in money" nocase
    $s5 = "largest holders of" nocase

  condition:
    2 of ($s*)
}
