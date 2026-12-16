rule ransomnote_blackmatter
{
  meta:
    description = "Detects BlackMatter ransomware ransom note (blackmatter.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/blackmatter"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "BlackMatter"

  strings:
    $s1 = "Your network is encrypted, and currently not operational" nocase
    $s2 = ">>> What guarantees?" nocase
    $s3 = ">>> How to contact with us?" nocase
    $s4 = "supp24yy6a66hwszu2piygicgwzdtbwftb76htfj7vnip3getgqnzxid.onion" nocase
    $s5 = "We strongly recommend you to do not MODIFY or REPAIR your files" nocase
    $s6 = "Warning! Recovery recommendations." nocase

  condition:
    3 of ($s*)
}
