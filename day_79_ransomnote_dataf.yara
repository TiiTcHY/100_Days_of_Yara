rule ransomnote_dataf
{
  meta:
    description = "Detects DataF Locker ransomware ransom note (How To Restore Your Files.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/dataf"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "DataF Locker"

  strings:
    $s1 = "BY DATAF L**OCKER" nocase
    $s2 = "pg3n5bteiatjf6rt7oa4xhzo4sj736rifjmk4gtowxjljuwwdv6mccyd" nocase

  condition:
    any of them
}
