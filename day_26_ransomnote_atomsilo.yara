rule ransomnote_atomsilo
{
  meta:
    description = "Detects AtomSilo ransomware ransom note (atomsilo.hta)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/atomsilo"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "AtomSilo"

  strings:
    $s1 = "Atom Slio" nocase
    $s2 = "We are AtomSilo." nocase
    $s3 = "WARNING! YOUR FILES ARE ENCRYPTED AND LEAKED!" nocase
    $s4 = "<small id=\"title\">Instructions</small>" nocase

  condition:
    2 of ($s*)
}
