rule ransomnote_0apt
{
  meta:
    description = "Detects 0APT ransomware ransom note (README0apt.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/0apt"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "0APT"

  strings:
    $s1 = "::: 0APT LOCKER :::" nocase
    $s2 = "-- 0apt Team --" nocase
    $s3 = "oaptxiyisljt2kv3we2we34kuudmqda7f2geffoylzpeo7ourhtz4dad" nocase
    $s4 = "-0APT-KEY" nocase
    $s5 = "encrypted by \"0apt\" group" nocase

  condition:
    2 of ($s*)
}
