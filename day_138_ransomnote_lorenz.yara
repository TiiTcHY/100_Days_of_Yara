rule ransomnote_lorenz
{
  meta:
    description = "Detects Lorenz ransomware ransom note (lorenz.txt, HELP_SECURITY_EVENT.html)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/lorenz"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Lorenz"

  strings:
    $s1 = "lorenzmlwpzgxq736jzseuterytjueszsvznuibanxomlpkyxk6ksoyd" nocase
    $s2 = "lorenzedzyzyjhzxvlcv347n5piltxamo755pzqpozh5l47kj7mxueid" nocase
    $s3 = "lorenzezzwvtk3y24wfph4jpho27grrctqvf6yvld7256rnoz7yg2eid" nocase

  condition:
    any of ($s1, $s2, $s3)
}
