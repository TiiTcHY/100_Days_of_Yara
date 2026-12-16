rule ransomnote_hive
{
  meta:
    description = "Detects Hive ransomware ransom note (HOW_TO_DECRYPT.txt, hive.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/hive"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Hive"

  strings:
    $s1 = "hiveleakdbtnp76ulyhi52eag6c6tyc3xw7ez7iqy6wc34gd2nekazyd" nocase
    $s2 = "hivecust6vhekztbqgdnkks64ucehqacge3dij3gyrrpdp57zoq3ooqd" nocase
    $s3 = "Please contact our sales department at" nocase
    $s4 = "Do not modify, rename or delete *.key" nocase

  condition:
    2 of them
}
