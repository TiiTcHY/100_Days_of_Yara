rule ransomnote_dagonlocker
{
  meta:
    description = "Detects Dagon Locker ransomware ransom note (dagonlocker.html)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/dagonlocker"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Dagon Locker"

  strings:
    $s1 = "Pwned by DAGON Locker" nocase
    $s2 = "by DAGON LOCKER" nocase
    $s3 = "get famouse as a company with a large data leak" nocase

  condition:
    any of them
}
