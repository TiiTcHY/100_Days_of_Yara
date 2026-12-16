rule ransomnote_termite
{
  meta:
    description = "Detects Termite ransomware ransom note (how to restore your files.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/termite"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "Termite"

  strings:
    $s1 = "termiteuslbumdge2zmfmfcsrvmvsfe4gvyudc5j6cdnisnhtftvokid.onion" nocase
    $s2 = "addictional information" nocase

  condition:
    all of them
}
