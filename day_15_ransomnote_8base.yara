rule ransomnote_8base
{
  meta:
    description = "Detects 8Base ransomware ransom note (8base_note.txt, 8base_note.hta, READ_NOTE.html)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/8base"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "8Base"

  strings:
    $s1 = "basemmnnqwxevlymli5bs36o5ynti55xojzvn246spahniugwkff2pad" nocase
    $s2 = "xb6q2aggycmlcrjtbjendcnnwpmmwbosqaugxsqb4nx6cmod3emy7sad" nocase
    $s3 = "xfycpauc22t5jsmfjcaz2oydrrrfy75zuk6chr32664bsscq4fgyaaqd" nocase
    $s4 = "t.me/eightbase" nocase
    $s7 = "recovery8files@onionmail.org" nocase
    $s8 = "8filesback@onionmail.org" nocase

  condition:
    1 of ($s*)
}
