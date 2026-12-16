rule ransomnote_quicklock
{
  meta:
    description = "Detects QuickLock ransomware ransom note (READ_ME_FILE_RECOVERY_<id>.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/quicklock"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "QuickLock"

  strings:
    $s1 = "Your Network Attached storage device has been compromised" nocase
    $s2 = "--QuickLock Team" nocase
    $s3 = "Control Panel > Shares" nocase
    $s4 = "dmkhn64rhzqtys7rns6zhtfgqyfbenrvwyaqi7lkvxhlj5yxbh2l54yd.onion" nocase
    $s5 = "sample of files that were collected from your NAS" nocase

  condition:
    3 of them
}
