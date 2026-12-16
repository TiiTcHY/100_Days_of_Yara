rule ransomnote_azov
{
  meta:
    description = "Detects Azov ransomware ransom note (RESTORE_FILES.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/azov"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Azov"

  strings:
    $s1 = "!Azov ransomware!" ascii wide nocase
    $s2 = "Hello, my name is hasherezade." ascii wide nocase
    $s3 = "@demonslay335" ascii wide nocase
    $s4 = "#TaiwanIsChina" ascii wide nocase

  condition:
    2 of ($s*)
}
