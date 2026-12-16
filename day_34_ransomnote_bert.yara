rule ransomnote_bert
{
  meta:
    description = "Detects Bert ransomware ransom note (note.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/bert"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "Bert"

  strings:
    $s1 = "Hello from Bert!" nocase
    $s2 = "bertblogsoqmm4ow7nqyh5ik7etsmefdbf25stauecytvwy7tkgizhad" nocase

  condition:
    $s1 or $s2
}
