rule ransomnote_lapiovra
{
  meta:
    description = "Detects Lapiovra ransomware ransom note (RansomNote.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/lapiovra"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "Lapiovra"

  strings:
    $s2 = "et22fibzuzfyzgurm35sttm52qbzvdgzy5qhzy46a3gmkrrht3lec5ad" nocase

  condition:
    $s2
}
