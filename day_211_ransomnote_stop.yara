rule ransomnote_stop
{
  meta:
    description = "Detects STOP/Djvu ransomware ransom note (stop.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/stop"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "STOP/Djvu"

  strings:
    $s1 = "helpteam@mail.ch" nocase
    $s2 = "helpmanager@airmail.cc" nocase
    $s3 = "Don't worry, you can return all your files!" nocase
    $s4 = "video overview decrypt tool" nocase
    $s5 = "Discount 50% available if you contact us first 72 hours" nocase

  condition:
    3 of ($s*)
}
