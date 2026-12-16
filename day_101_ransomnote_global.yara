rule ransomnote_global
{
  meta:
    description = "Detects GLOBAL ransomware ransom note (README_Global.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/global"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "GLOBAL"

  strings:
    $s1 = "gdbkvfe6g3whrzkdlbytksygk45zwgmnzh5i2xmqyo3mrpipysjagqyd.onion" nocase
    $s2 = "vg6xwkmfyirv3l6qtqus7jykcuvgx6imegb73hqny2avxccnmqt5m2id.onion" nocase
    $s3 = "Only GLOBAL holds the decryption keys" nocase
    $s4 = "**GLOBAL operates globally.**" nocase
    $s5 = "This is not personal. Just business." nocase

  condition:
    2 of ($s*)
}
