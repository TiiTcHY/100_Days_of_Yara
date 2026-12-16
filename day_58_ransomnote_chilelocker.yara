rule ransomnote_chilelocker
{
  meta:
    description = "Detects ChileLocker ransomware ransom note (readme_for_unlock.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/chilelocker"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "ChileLocker"

  strings:
    $s1 = "Your security perimeter was BREACHED" nocase
    $s2 = "This README-FILE here for you to show you our presence" nocase
    $s3 = "Critically important servers and hosts were completely ENCRYPTED" nocase
    $s4 = "Hire any third-party negotiators (recovery/police and etc)" nocase

  condition:
    all of ($s1, $s2, $s3, $s4)
}
