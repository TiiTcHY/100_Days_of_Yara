rule ransomnote_hellokitty
{
  meta:
    description = "Detects HelloKitty ransomware ransom note ([File_Name].README_TO_RESTORE)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/hellokitty"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "HelloKitty"

  strings:
    $s1 = "gunyhng6pabzcurl7ipx2pbmjxpvqnu6mxf2h3vdeenam34inj4ndryd" nocase
    $s2 = "help solve problems in your IT infrastructure that were the cause of the current situation" nocase
    $s3 = "we will decrypt one non-important file for free to convince you of our honesty" nocase
    $s4 = "of your critical date was leaked from your File, DEV and SQL servers" nocase

  condition:
    1 of ($s1,$s2) or ($s3 and $s4)
}
